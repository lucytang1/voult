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
| Tags | `hex(SHA-256("voult/1/vault-tag" ‖ id)[..8])`, `hex(SHA-256("voult/1/device-tag" ‖ id)[..8])` |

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

**Own view** of a frame F: the result of section 4 applied to the member frames that are ancestors of F. Views repeat constantly, so store for each frame an index into a table of views, keyed by the set of member frames. A frame with one data parent has its parent's view. A member frame starts a new one.

Canonical order everywhere is `(depth, hash)`.

`is_ancestor` must be quick for the fold. Hint: in canonical order, a frame v is a *cut* when it is the only head after inserting it and no later frame has a parent before v. Everything before a cut is an ancestor of everything from the cut on. Number the segments between cuts; only pairs inside one segment need a walk, pruned by depth. Recomputing cuts after an insert must not cost O(n) for the ordinary case of extending the only head.

`load` for 20,000 frames: parse and verify on all cores with `std::thread::scope`.

## 4. Membership

### 4.1 Words

- **Principal**: a computer or a recovery key.
- X **precedes** Y: X is an ancestor of Y.
- A **line** of recovery keys: a key, then the key it was replaced by *with its own co-signature*, and so on. The last is the line's **tip**. A line can also end **vacant** (4.3).
- The **root line** starts at the genesis recovery key. Only holders of a root file can extend it: no computer can. Every other line starts at an uncosigned `RotateRecovery`.
- `recovery` (the result) lists the keys that may sign `Reset`: the root line's tip first (if not vacant), then tips of other live lines. The last entry is **current**; new epochs are sealed to it, and only it may sign `Add`, `Remove`, `Epoch` and `Share`. The list can be empty; then new epochs are sealed to computers only and the app asks the user to make a new recovery file.

Two principles decide every case below. A recovery key is retired only by a signature made with that key (or, for keys outside the root line, by the root line). And when a conflict cannot be decided safely, nobody gains authority from it.

### 4.2 Allowed in the own view

| Operation | Signer in own view | Also required |
|---|---|---|
| `Genesis` | its own `recovery` key | only as the root |
| `Add` | member, or current recovery key | device not in `removed` |
| `Remove` | member, or current recovery key | target is a member |
| `Epoch`, `Share` | member, or current recovery key | |
| `RotateRecovery` | member | new key never named before in this view (genesis or any rotation). With `cosign`: `old` in `recovery` and the signature valid for this frame |
| `Reset` | any key in `recovery` | `members` not empty, no duplicates |
| data frame | member | |

### 4.3 Lines and retirement

Computed over **all** member frames in the input, before and independently of the choice of a base.

`follow(k)`: let C be the cosigned rotations in the input with `old = k`.

- C empty: k is the tip.
- Otherwise k is **retired**. If C has one entry c, c is **chosen**. If it has several, somebody else has the file for k, or the user did it twice. Run the fixpoint of 4.5 over the whole input in *trial* mode: operations signed by k that do not precede every entry of C are ignored. Grade each entry: 2 if its author is introduced and not removed by an effective `Remove`; 1 if introduced; 0 if not. A single entry with the highest grade is chosen. If the highest grade is shared, nothing is chosen and the line is vacant.
- With c chosen, continue with `follow(c.new)`. A key seen before ends the line vacant.

Consequences of retirement:

- Every operation signed by a retired key k is **void** unless it precedes the chosen rotation, or, when vacant, unless it precedes every entry of C. This includes `Remove` and `Reset`.
- A chosen rotation c on the **root** line also retires every other line: an operation signed by a key u of another line is void unless it precedes c, or c precedes an uncosigned rotation that started u's line. The line itself is live only in the second case.
- The new key of a rotation that was not chosen has no authority at all.

In trial mode and in 4.5 without a base, a `Reset` introduces the computers it lists, like an `Add` that no removal can stop.

### 4.4 Choosing the base

1. Consider the Resets that are not void and whose signer is on the root line, or on a line started by an uncosigned rotation that is valid in the fixpoint of 4.5 over the whole input (no base).
2. Drop any that precedes another one left.
3. Prefer a signer on the root line, then the greatest depth, then the greatest hash. That is the base W.

With a base W: start from `members = W.members` minus ids in `removed` of W's own view; `removed` = that own view's `removed` plus its members that W does not list. Only operations that W precedes are considered further; all other member operations are ignored (plan rule 6), except that lines (4.3) are always computed from everything.

Without a base: start from the genesis content, and consider all operations.

### 4.5 Who is introduced, and the fixpoint

Void operations (4.3) are left out first. Among the considered operations, two kinds are **kills**: `Remove(d)` kills d; an uncosigned `RotateRecovery` kills the key that was current in its own view.

An operation X by signer s is **stopped** by a kill K of s when X does not precede K and X is not K. `Remove` and `Reset` are never stopped by a kill (plan rule 5: if two computers remove each other, both are out). `Add`, `Epoch`, `Share` and uncosigned `RotateRecovery` are. Cosigned rotations take no part here: 4.3 decides them.

An operation is **valid** given a set S of effective kills when it is not stopped by a kill in S, and its signer is **introduced**:

- a computer: it is a base member, or the target of a valid `Add` that precedes the operation;
- a recovery key: it is on the root line, or on the line of the base's signer, or on a line started by a valid uncosigned rotation that precedes the operation. For keys further along a line, the rotation naming the key precedes the operation.

Kills and Adds depend on each other and can form a circle (T adds X, U adds Y, X removes U, Y removes T). Solve with the alternating fixpoint, which does not depend on processing order:

```
gamma(S)  = the kills that are valid given S
low = {} ; high = gamma(low)
repeat: low' = gamma(high) ; high' = gamma(low') ; until both are unchanged
effective = high
```

A kill that stays undecided counts as effective: everyone in the circle is out, which matches rule 5 and never lets a removed computer back in.

Result:

- `removed` = base `removed` plus the target of every effective `Remove`.
- `members` = base members plus targets of valid Adds, minus `removed`. An id in `removed` never returns, even if an Add of the same id is concurrent; an Add of an id in the base's `removed` introduces nothing.
- `recovery`: the root line's tip; then the tip of the line of W's signer, if that is another line and it is live; then the tips of live lines started by valid uncosigned rotations among the considered operations, in canonical order of those rotations. Vacant lines are left out. A key is listed once, at its first position.
- `recipients[e]` = every recipient of e in any `sealed` list of **any** frame in the input, void or not. `holders[e]` = that plus the authors of those frames and of the frame that creates e. Being conservative here is the point: whoever might know a key makes the epoch unclean.

An epoch is **clean** when its holders are all in `members ∪ {current recovery key}`. A writer uses the lowest clean epoch whose key it has, and otherwise creates one with an `Epoch` operation.

### 4.6 Which data counts

`counts(F)` for a data frame F by computer d, in the resolution R of a set of frames:

1. If R has a base W and F precedes W: the answer is `counts(F)` in the resolution of W's own view.
2. Otherwise: d is a base member, or some valid `Add` of d precedes F; **and** F precedes every effective `Remove` of d.

### 4.7 Conventions for writers

- Every new epoch key is sealed to all remaining members, **including the author**, and to the current recovery key.
- `Add` seals every epoch key the signer has to the new computer.
- `Reset` and `RotateRecovery` seal every epoch key the signer has to the current recovery key they leave behind. `RotateRecovery` seals every epoch key the signer has to the new recovery key. (The plan listed only the new epoch; without the older keys a new file could not read older data.)
- After receiving frames, an unlocked computer that holds an epoch key missing from some current principal writes a `Share`.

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
| Circular removals | Undefined in the plan. All in the circle are out (4.5) |
| Reset against a concurrent cosigned rotation | Plan rule 6 says Reset overrides everything it has not seen; 7.5 says a cosigned rotation retires the old key fully. The rotation wins, or a stolen old file could take over the vault |
| Concurrent Resets | A file on the root line wins over any other, so a thief who rotated the recovery file without the old one cannot out-reset the user |
| Two cosigned replacements of one file | The one written by a computer whose membership does not depend on the disputed file wins. If that does not decide it, neither counts and the user is asked for a new file (4.3) |
| Reset and removed ids | Rule 4 still holds: a Reset cannot bring back an id removed before it. "Take back control" gives this computer a new identity when needed |
| Epoch cleanliness | Counts authors as well as recipients, since an author knows the key |

## 9. What a hostile party can still do

- A computer that was removed can still remove others, if its frames reach them: it writes a `Remove` that pretends not to have seen its own removal, and plan rule 5 lets removals win on both sides. It never gets back in and gains no data, but it can shut the user's computers out until the recovery file is used. After a "Take back control" with everything seen, its old-dated frames have no effect any more. The app must therefore tell the user, when a computer is removed because it was stolen, to also sign it out of Drive or Dropbox.
- A current member can flood the log or hand out junk key copies. It could read and copy everything anyway; removing it stops new data, but its old frames stay.
- Someone with a stolen recovery file, access to the mailbox **and** the situation that the user's only remaining computer was itself added by that same file, can contest its replacement. The two look identical to any observer. Nobody gains authority from it: at worst the user's computer reports that it was removed, keeps its data, and the user starts a new vault from an export.
- A computer that wrote under a new epoch and was removed before it saw a concurrently added computer can leave data that no remaining computer can read. The recovery file current at that time can.
