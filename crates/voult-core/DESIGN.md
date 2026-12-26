# voult-core design

Fixes what `plans/local-first-redesign.md` sections 5 to 8 leave to the implementation. Every computer must compute the same answer from the same frames, so anything that affects a result is written here and tested. If this file and the plan disagree on a security property, stop and ask.

## 1. Crypto formats

| Thing | Definition |
|---|---|
| `derive(key, label)` | HKDF-SHA256, no salt, `ikm = key`, `info = "voult/1/" + label`, 32 bytes |
| `seal` / `open` | XChaCha20-Poly1305, random 24-byte nonce first, tag last |
| Password key | `NFKD(password)` as UTF-8, `Argon2id(v0x13)` to 32 bytes, then `derive(.., "password-slot")` |
| Principal id | `SHA-256("voult/1/device" ‖ sign ‖ kem ‖ net)` or `SHA-256("voult/1/recovery-id" ‖ sign ‖ kem)` |
| Recovery keys | `ikm` = the 20 secret bytes. Ed25519 seed = HKDF `info "voult/1/recovery-sign"`. X25519 private key = HKDF `info "voult/1/recovery-kem"` (used as raw X25519 scalar bytes) |
| Epoch id | `SHA-256("voult/1/epoch" ‖ key)`. A commitment: the opener checks it, so nobody can hand different keys to different computers |
| Data key | `derive(epoch_key, "data")` |
| Sealed epoch key | HPKE base mode, `info "voult/1/epoch-seal"`, `aad = epoch id ‖ recipient id`, plaintext = 32 key bytes |
| Signature | Ed25519 over `context ‖ message`. Contexts: `"voult/1/frame"`, `"voult/1/cosign"`, later `"voult/1/join"` |
| Cosign message | `vault_id ‖ old id ‖ new id ‖ id of the authoring computer ‖ SHA-256(parent hashes in order)`. Tied to one frame position, so a copy pasted into another frame does not verify |
| Accepted Argon2id settings | 64 MiB to 2 GiB, 3 to 16 passes, 1 to 16 lanes. A `PasswordSet` outside that is never adopted |
| Tag of a computer in logs | `hex(SHA-256("voult/1/device-tag" ‖ id)[..8])`. The mailbox's names are voult-sync's |

HPKE with an all-zero shared secret must fail (small-order public key).

## 2. Frame bytes

`postcard(Header) ‖ varint(body length) ‖ body ‖ signature (64 bytes)`, nothing after it.

- The signature covers every byte before it. The hash is SHA-256 of all bytes, signature included. Frames are never re-encoded: hash, signature and associated data always use the received bytes.
- `parse` rejects: over 1 MiB (checked before anything else), version other than 1, more than 64 parents, parents not strictly ascending, body length not matching the input exactly, `Member` with an epoch, `Data` without one, no parents unless `vault_id` is zero, `vault_id` zero with parents or with depth other than 0 or with kind Data.
- Never allocate from an attacker-supplied length. Parsing must not panic on any input.
- Data body: `seal(data_key, aad = header bytes, padded)`, where `padded = u32 LE length ‖ plaintext ‖ zeros` and `padded.len()` is 256 or the next power of two, capped so the whole frame fits in 1 MiB (the last bucket may be the exact maximum). Opening checks that the padding is zeros and the length is in range.
- Member body: `postcard(MemberOp)`, no trailing bytes.

## 3. Graph

A frame is **admitted** only when all its parents are admitted. Admission is a pure function of the frame and its ancestors, so all computers accept and reject the same frames, and a rejected frame is rejected for ever (its descendants stay unadmitted).

Checks, in order: same vault; `depth == 1 + max(parent depth)`; author allowed (section 4.2) in the frame's **own view**; signature with the public key found in that view; member operation well formed.

**Own view** of a frame F: the result of section 4 applied to the member frames that are ancestors of F. Views repeat constantly, so store for each frame an index into a table of views, keyed by the set of member frames. A frame with one data parent has its parent's view. A member frame starts a new one, except `Epoch` and `Share`, which change nobody's standing.

A member frame's resolution is made from its own view's by adding the one operation (`member/follow.rs` says why the result is the same), so that a long chain does not resolve everything again at every step. Where the own view's resolution is not at hand, as after a merge, section 4 is applied in full.

Canonical order everywhere is `(depth, hash)`.

`is_ancestor` must be quick for the fold. Hint: in canonical order, a frame v is a *cut* when it is the only head after inserting it and no later frame has a parent before v. Everything before a cut is an ancestor of everything from the cut on. Number the segments between cuts; only pairs inside one segment need a walk, pruned by depth. Recomputing cuts after an insert must not cost O(n) for the ordinary case of extending the only head.

`load` for 20,000 frames: parse and verify on all cores with `std::thread::scope`.

## 4. Membership

### 4.1 Words

- **Principal**: a computer or a recovery key.
- X **precedes** Y: X is an ancestor of Y. An operation **names** a recovery key: `Genesis` and `RotateRecovery` do.
- **Replacement** of k: a `RotateRecovery` cosigned by k. A rotation without cosignature replaces nothing.
- The **root line**: the genesis recovery key, then the key that replaced it, and so on (4.3). Keys on it are trusted by themselves. Every other recovery key is trusted only as far as the computer that wrote the rotation naming it.
- `recovery` (the result) lists the keys that may sign `Reset`. The last one is usually **current** (4.5): new epochs are sealed to it, and only it may sign `Add`, `Remove`, `Epoch` and `Share`. There may be no current key; then new epochs are sealed to computers only and the app asks for a new recovery file.

Two principles decide every case below:

1. **Every removal counts.** Whoever was allowed to write a `Remove` in its own view removes its target, whatever later turns out about the signer. Only a `Reset` signed by a key on the root line sets removals aside (4.4).
2. **An introduction needs a signer that still stands** (4.5). When it is not clear who may introduce, nobody is introduced.

So a dispute can shut computers out, but never lets one in.

### 4.2 Allowed in the own view

| Operation | Signer in own view | Also required |
|---|---|---|
| `Genesis` | its own `recovery` key | only as the root |
| `Add` | member, or current recovery key | device not in `removed` |
| `Remove` | member, or current recovery key | target is a member |
| `Epoch`, `Share` | member, or current recovery key | |
| `RotateRecovery` | member | new key never named before in this view (genesis or any rotation). With `cosign`: `old` in `recovery` and the signature valid for this frame |
| `Reset` | any key in `recovery` | `members` not empty, no duplicates. Signed by a key that is not on the root line of the own view: only computers that are members there, and `keep` empty. `keep` sorted, no duplicates, at most `MAX_KEEP` |
| data frame | member | |

### 4.3 Replaced recovery keys

Computed over **all** member frames in the input, before and independently of the choice of a base.

`C(k)` is the set of replacements of k. Usually it has at most one entry. With several, either the user replaced the file on two computers at once, or somebody else has the file for k. `T(k)`, the **deciding** replacements, are those entries of `C(k)` whose author was introduced **without k**; if there are none, all of `C(k)`.

*Introduced without k*: go through the `Add`, `Reset` and `RotateRecovery` operations in canonical order and accept each whose signer is not k and is

- the genesis computer, or a computer that an accepted `Add` or `Reset` preceding the operation introduces, or
- the genesis recovery key, or a recovery key named by an accepted rotation preceding the operation.

An author is introduced without k when its replacement is accepted. Without this rule a replaced file alone could dispute its replacement: it can sign, with an old date, an `Add` for a computer that then replaces it once more.

**The root line** starts at the genesis recovery key and goes on as long as `T` of its last key names a single key that is not on the line yet. An entry of `T` names a key *on* the line only if the line goes on with it. If `T` names several keys, the line ends there, and the keys named stand on their authors like any other (4.5).

**Retired.** For an operation X signed by k, k is *not retired* at X when X precedes every entry of `T(k)`. At the end of the log, k is not retired when `C(k)` is empty.

A replacement on the root line also retires what came before it: a rotation s is *outlived* at X by every entry r of `T` of a root line key such that s precedes r, unless X precedes r. (At the end of the log: whenever there is such an r.)

### 4.4 The base

The **base** W is a `Reset` that sets aside every member operation that does not come after it. Candidates are the `Reset`s signed by a key k on the root line such that k is not retired at the `Reset` and, unless k is the genesis key, an entry of `T` naming k on the root line precedes it. A `Reset` is no candidate either when it is *overruled*: a later one R (greater depth, then hash) signed by k does not follow it, and R precedes some entry of `T(k)`. W is the candidate with the greatest depth, then the greatest hash. Without candidates there is no base.

Overruling matters only when `T(k)` has several entries. The base must then precede all of them, so a side that wrote its replacement without having seen R takes R away as a base. Without this rule an older `Reset` of a thief that the user's R had set aside would become the base, and let in computers the user never had under Devices.

This depends on 4.3 only, so there is nothing circular and nothing to repeat. The **considered** operations are those that W precedes, or all of them without a base.

From W follow:

- `members` starts as `W.members` minus ids in `removed` of W's own view. Without a base: the genesis computer.
- `removed` starts as that view's `removed` plus its members that W does not list. Without a base: empty.
- Keys that stood in W's own view on a computer among the base members keep standing on it.

Every other considered `Reset` introduces nobody and sets nothing aside. It removes everybody it does not list, also computers its signer had never seen. A file outside the root line can therefore remove, but cannot undo a removal: a computer could plant such a file while it is a member, and any rule that lets the file set removals aside gave that computer a way back.

### 4.5 Who stands

One pass over the considered operations in canonical order, so that everything an operation depends on is decided before it.

The **removals of a computer d**, seen from an introduction a of d, are every considered `Remove` of d, and every considered `Reset` that does not list d and does not precede a. A base member counts as introduced by the base, which precedes everything considered.

**A computer d stands at X** when some valid introduction a of d precedes X and X precedes every removal of d seen from a. X itself is not counted as a removal here, so a `Reset` need not list its signer's computer.

**A recovery key k stands at X** when it is not retired at X and one of these holds:

- k is the genesis recovery key;
- k is on the root line, and an entry of `T` naming it there precedes X;
- some valid rotation s naming k precedes X, s is not outlived at X, and X precedes every removal of the author of s (seen from an introduction of the author that precedes s).

**Valid introductions**: every considered `Add` whose signer stands at it and whose target is not in the base's `removed`. **Valid rotations**: every considered `RotateRecovery` whose signer stands at it.

Result:

- `removed` = the base's `removed`, the target of every considered `Remove`, and for every considered `Reset` the members of its own view that it does not list.
- `members` = computers with a valid introduction (or base membership) from which no removal is seen, minus `removed`.
- `recovery` = the keys that stand after the last operation: not retired; and on the root line, or named by a valid rotation that is not outlived and whose author is in `members` by an introduction that precedes the rotation (this includes the rotations carried over by the base, 4.4). Each has a **place**: for the base's signer the base itself, because whoever signed it has that file; for a key on the root line the entry of `T` naming it there; for the genesis key the genesis; otherwise such a rotation. If there are several, the first in canonical order. The list is in canonical order of the places.
- `current` = the last of `recovery`, unless some rotation in the input descends from its place and names a key that is not in `recovery`. Then a newer file existed and died with its computer; the older one may be the lost or stolen one it was meant to replace, so there is no current key until a new file is made.
- `recipients[e]` = every recipient of e in any `sealed` list of **any** frame in the input, valid or not. `holders[e]` = that plus the authors of those frames and of the frame that creates e. Being conservative here is the point: whoever might know a key makes the epoch unclean.

An epoch is **clean** when its holders are all in `members ∪ {current recovery key}`. A writer uses the lowest clean epoch whose key it has, and otherwise creates one with an `Epoch` operation.

If two computers remove each other, both are out (plan rule 5).

### 4.6 Which data counts

`counts(F)` for a data frame F by computer d, in the resolution R of a set of frames:

1. If R has a base W, F precedes W and d is in `W.keep`: F counts.
2. Otherwise, if F precedes W: the answer is `counts(F)` in the resolution of W's own view.
3. Otherwise: d stands at F. For a base member the introduction need not precede F, which may be concurrent with W.

`keep` lists computers whose history the user vouches for, also under an identity that W does not list any more. Without it, a removed computer could take the user's saved data away for good: a `Remove` with an old date makes everything its target wrote since then not count, and "Take back control" would have to accept that view. It covers only what the author of W had: a lasting right to write would let a computer that is removed later go on writing with old dates. What a kept computer wrote and W does not follow counts after another "Take back control" that has it.

### 4.7 Conventions for writers

- Every new epoch key is sealed to all remaining members, **including the author**, and to the current recovery key.
- `Add` seals every epoch key the signer has to the new computer.
- `Reset` and `RotateRecovery` seal every epoch key the signer has to the current recovery key they leave behind. `RotateRecovery` seals every epoch key the signer has to the new recovery key. (The plan listed only the new epoch; without the older keys a new file could not read older data.)
- After receiving frames, an unlocked computer that holds an epoch key missing from some current principal writes a `Share`.

- A frame takes at most `MAX_PARENTS` parents. With more heads, writers first merge them: the current recovery key and computers with an empty `Share`, any other recovery key with a `Reset` that lists every present member and has an empty `keep`. The first merge names the heads that bring in the signer, then those with the newest frames that decide membership. A flood of heads must not stop anybody from taking back control.
- One frame carries at most 4,000 sealed keys. What does not fit follows in `Share`s of the computer.

### 4.8 What a computer that is out still holds

A computer that is no longer a member, whether it is in `removed` or its introduction no longer stands, writes nothing more, but its user can export what it holds. The ordinary view may count less than the user last saw there (9). So every computer keeps two facts about each data frame, locally and next to the frame:

- **noted**: it counted at some time while this computer was a member. Never taken back.
- **shown**: it counts in the present view, as long as this computer is a member. When it is out, the last such answer stays.

The export is the fold of the *shown* frames: exactly what the user last saw as a member. From the fold of the *noted* frames it adds, as extra copies, every item and every value of an item that is missing there. A value is what a field shows or holds as a rival; empty ones are not copied. Each added item's title ends with `(recovered copy)`; a copy made for a missing value has an id derived from the item's (`SHA-256("voult/1/copy" ‖ id ‖ u64 LE n)[..16]`, with the next `n` when an item already has it) and is not trashed. `Graph::to_note` says what a change to the log does to both notes, and the store writes it with the frames. *Noted* alone is not enough: a write by a computer that was removed a moment later would replace, or purge, what came back when it stopped counting. *Shown* alone is not enough either: an old-dated removal can empty the view just before this computer is put out.

This view is for reading only. Nothing written to the log and no `State` ever depends on it.

## 5. Operations

Data plaintext: `varint count`, then for each `u16 LE type ‖ varint length ‖ payload`. Types: 1 Set, 2 Trash, 3 Restore, 4 Purge, 5 FolderSet, 6 FolderTrash, 7 VaultSet, 8 PasswordSet. Payloads are postcard: Set `(item, field, value bytes)`, Trash/Restore/Purge/FolderTrash the bare id, FolderSet `(folder, name)`, VaultSet `(key, value bytes)`, PasswordSet the record. Left-over bytes make the operation Unknown. A value is `u16 LE kind ‖ bytes` with kinds 0 Empty, 1 Text, 2 Secret, 3 UrlList, 4 Note, 5 SsoList; Text, Secret and Note hold raw UTF-8, the lists postcard. Unknown types and kinds are preserved exactly.

Item fields: `type` (Text `login` or `note`), `title`, `username` (Text), `password` (Secret), `urls` (UrlList), `sso` (SsoList), `notes` (Note), `folder` (Text, folder id in hex, or Empty), `favicon` (Text). `VaultSet` keys: `name`, `device/<principal id hex>` (computer names), `mailbox` (Text hint: `drive` or `dropbox`), `never/<origin>` (do not offer to save here).

## 6. Fold

Only frames with `counts` and readable contents take part. Position of an operation = (frame, index in frame). A **supersedes** B when B's frame precedes A's, or both are in one frame and A comes later.

- Current value of a register = the write with the greatest `(depth, hash, index)`. This always picks a write nothing supersedes.
- Writes that nothing supersedes are the tips. `rivals` = tips other than the winner whose value differs from the winner's. `two_versions` = the `password` field has rivals.
- `Set` and `Restore` are writes to the item. An item is trashed when it has at least one `Trash` and every write is superseded by some `Trash`. The same rule with `Purge` removes the item from the state. An item with no `Set` at all does not exist.
- Folders: `FolderSet` is the write, `FolderTrash` the trash. A folder that is trashed is not in `folders`; its surviving items are Unfiled.
- `created_ms` of an item = smallest over its writes, `modified_ms` = the current values' largest. Display only.
- `password` = winning `PasswordSet`.

Two folds of equal frame sets are equal, whatever order the frames arrived in, and `State` never depends on local data.

Budget: 20,000 frames load, decrypt and fold in under 500 ms in a release build.

## 7. Packs

`"VLTP" ‖ 0x01 ‖ (u32 LE length ‖ frame bytes)*`. At most 16 MiB; each length 1..=1 MiB and inside the input.

## 8. Changes and clarifications to the plan

| Point | Decision and reason |
|---|---|
| New recovery key and old epochs | `RotateRecovery` carries older epoch keys too. Otherwise a new file cannot read data saved before it |
| Epoch commitment | It is the epoch id itself |
| Removals by a computer whose own introduction is cancelled | Plan rule 2 cancels everything such a computer did. Its removals now stay: otherwise a removed computer gets back in by removing, with an old date, whoever added its remover. This also settles circular removals: all in the circle are out (4.1, 4.5) |
| Reset against a concurrent replacement of the file | Plan rule 6 says Reset overrides everything it has not seen; 7.5 says a cosigned rotation retires the old key fully. The replacement wins, so the Reset introduces nobody, or a stolen old file could take over the vault. What the Reset removes stays removed: a computer that was thrown out must not come back because the file was replaced elsewhere at the same time |
| A replaced file can still remove | Follows from the same rule: with an old date, somebody holding a replaced file and the mailbox can shut computers out. The new file undoes it with a Reset. The alternative was that a removal can silently stop counting |
| Concurrent Resets | A file on the root line wins over any other, so a thief who rotated the recovery file without the old one cannot out-reset the user |
| Two cosigned replacements of one file | The one written by a computer introduced without that file wins. If all of them were, both new files work, each only as long as the computer that made it is not removed (4.3). If none was (both computers were restored from that file), neither the files nor the computers stand; see 9 |
| A recovery file made without the old one | Stands on the computer that made it, also after it signed a `Reset`: when that computer is removed or not listed, the file stops working, no older file takes its place, and the app asks for a new one. Otherwise a computer that is later removed as stolen could leave a recovery key behind and read everything new |
| Reset and removed ids | Rule 4 still holds: a Reset cannot bring back an id removed before it. "Take back control" gives this computer a new identity when needed |
| Epoch cleanliness | Counts authors as well as recipients, since an author knows the key |

## 9. What a hostile party can still do

- More than 64 concurrent frames that each change membership do not fit into one merge. "Take back control" still works, but may set aside a removal among them; the removed computer is then under Devices again and can be removed again.
- A computer that was removed can still remove others, if its frames reach them: it writes a `Remove` that pretends not to have seen its own removal. It never gets back in and gains no data written by a computer that has seen the removal, but it can shut the user's computers out until the recovery file is used. What the user's computers saved after that date does not count either, until "Take back control" with a file on the root line names them in `keep`; the removed computers themselves can still export all of it (4.8). The app must tell the user, when a computer is removed because it was stolen, to also sign it out of Drive or Dropbox. After a "Take back control" with a file on the root line, its old-dated frames have no effect any more.
- A recovery file that was made **without the old one** is weaker, and so is every later file of that vault. It can restore a computer and remove others, but not undo removals, and the removal in the first point also takes away the file, if it hits the computer that made it. Nothing can tell that apart from a thief's computer planting a file and then being removed. The user starts a new vault from an export.
- The same holds after two computers replaced the file at the same time: both new files work, neither is on the root line. The app says so.
- A computer that was a member can leave the vault without a current recovery key, by a rotation without the old file from before its removal or with a date before it. New data is then not sealed to any file until the user makes a new one, although the old file is still good for a `Reset`. The mirror image is a user who made a new file on a computer that somebody else then removed, where the old file must not be used again. The app asks for a new file after such a removal, at once and until it is made.
- A thief's computer that is still under Devices can do what any member can, making recovery files included, also co-signed by a file the user has replaced. They stop working when it is removed.
- A replaced recovery file, together with the mailbox, can shut computers out in the same way until the new file is used.
- After a restore from the recovery file, the restored computer and those it adds go back to that file. If one of them replaces the file later, somebody who holds the replaced file and can write to the mailbox can add a computer with an old date, let that one replace the file as well, and so take away the new file and shut out the computers that go back to it. If no other computer is left, the vault is lost to its owner. The two histories are mirror images, so no rule can prefer the user's. Two computers restored from the same file that both replace it before they see each other do the same by accident. Nobody gains data; every computer keeps what it has and can export it to a new vault.
- Somebody who holds the current recovery file and can write to the mailbox owns the vault, also without a computer: they add one, and it replaces the file. The user's own file can no longer undo that, and removing the computer does not either. It looks the same as a restore followed by a new file. When a replacement appears that the user did not make, the app says so and advises a new vault.
- Somebody with a replaced file and the mailbox can dispute the replacement so that a "Take back control" by the old file is overruled (4.4). Everybody it had let in is then out, the thief's computers too. If both sides named the same new file, that file takes the vault back.
- A "Take back control" can stop counting when a frame arrives that it had not seen: a later "Take back control", or a replacement of the file made elsewhere at the same time. Then the computers it let in are out, its `keep` is gone, and what it had set aside takes effect again; if two were made at once, a computer that only the other one removed is back under Devices. The app says that "Take back control" was undone, shows Devices, and offers the export.
- What a file did before it was replaced stays. If somebody used it to let a computer in, that computer is under Devices until it is removed; the app shows the list after a replacement.
- A file that was replaced **without** itself (the user no longer had it) can still sign `Reset` (plan 7.5). Whoever finds it and can write to the mailbox can take the vault over and read what is written from then on. The app says so when such a file is made: if somebody else may have the old one, start a new vault instead.
- A current member can flood the log or hand out junk key copies. Long chains and wide branches load in seconds, but 20,000 member frames that fork and merge again at every step take about a minute at each unlock. It could read and copy everything anyway; removing it stops new data, but its old frames stay.
- Somebody who holds a replaced recovery file **and** a computer that was once a member, and can still reach the mailbox, can dispute the replacement and then shut everybody out for good. They gain no authority and no data. The user starts a new vault from an export.
- If the replacement was written by a computer that was itself added by that file (every other computer lost, vault restored from the file), such a thief looks more trustworthy than the user and wins the dispute. The user's computer reports that it was removed and writes nothing more; but another old computer of the user that comes back later would go on writing to a vault the thief can read. No rule can tell the two apart. After a theft of computer and file together: cut off the mailbox first, or start a new vault.
- A removal that is written while "Take back control" is running elsewhere and still lists that computer is set aside (plan rule 6). The computer stays under Devices and can be removed again. The same goes for two "Take back control" at once: one wins, and what only the other removed stays.
- A computer that wrote under a new epoch and was removed before it saw a concurrently added computer can leave data that no remaining computer can read. The recovery file current at that time can, if there was one.
