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
| Cosign message | `vault_id ‖ old principal id ‖ new principal id` |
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
- **Recovery stack**: recovery keys that can still sign `Reset`. The last is **current**. Only the current one may sign other operations. A lower index outranks a higher one: index 0 is closest to the file the user first saved.
- X **precedes** Y: X is an ancestor of Y.
- **Kill**: an operation that ends a principal's authority.

### 4.2 Allowed in the own view

| Operation | Signer in own view | Also required |
|---|---|---|
| `Genesis` | its own `recovery` key | only as the root |
| `Add` | member, or current recovery key | device not in `removed` |
| `Remove` | member, or current recovery key | target is a member |
| `Epoch`, `Share` | member, or current recovery key | |
| `RotateRecovery` | member | new key not in the stack. With `cosign`: `old` in the stack and signature valid |
| `Reset` | any key in the stack | `members` not empty, no duplicates |
| data frame | member | |

### 4.3 Choosing the base

Input: a set of member frames closed under ancestors, starting at genesis.

1. A `Reset` signed by key k is **dead** if some cosigned `RotateRecovery` retires k and the Reset does not precede it. (A cosigned rotation is a statement by the holder of k that nothing else signed by k counts. Plan 7.5: "retires it fully".) A cosigned rotation retires `old` and every key above it in its own view's stack.
2. Of the live Resets, drop any that precedes another live Reset.
3. Of the rest take the lowest signer index in its own view's stack, then the greatest depth, then the greatest hash. That is the base W.

With a base W: start from `members = W.members` minus ids in `removed` of W's own view; `removed` = that own view's `removed` plus its members that W does not list; stack = own view's stack cut after the signer. Only operations that W precedes are considered further; all others are void (plan rule 6).

Without a base: start from the genesis content, and consider all operations.

### 4.4 Kills among the considered operations

- `Remove(d)` kills d.
- `RotateRecovery` without cosign kills the key that was current in its own view.
- `RotateRecovery` with cosign kills `old` and every key above it in its own view.

An operation X by signer s is **stopped** by a kill K of s when X does not precede K (and X is not K).

- `Remove` is never stopped by a kill, except that a cosigned rotation stops a `Remove` signed by a key it retires. (Plan rule 5: if two computers remove each other, both are out.)
- A cosigned `RotateRecovery` is never stopped. Its authority is the recovery key, not the computer that wrote it.
- `Add`, `Epoch`, `Share` and `RotateRecovery` without cosign are stopped by any effective kill of their signer.

An operation is **valid** given a set S of effective kills when it is not stopped by a kill in S, and its signer is **introduced**: it is a base member, or a recovery key in the base stack or introduced by a valid rotation that precedes the operation, or the target of a valid `Add` that precedes the operation. (For a cosigned rotation, only `old` has to be introduced.)

Kills and Adds depend on each other and can form a circle (T adds X, U adds Y, X removes U, Y removes T). Solve with the alternating fixpoint, which does not depend on processing order:

```
gamma(S)  = the kills that are valid given S
low = {} ; high = gamma(low)
repeat: low' = gamma(high) ; high' = gamma(low') ; until both are unchanged
effective = high
```

A kill that stays undecided counts as effective: everyone in the circle is out, which matches rule 5 and never lets a removed computer back in.

### 4.5 Result

- `removed` = base `removed` plus the target of every effective `Remove`.
- `members` = base members plus targets of valid Adds, minus `removed`. An id in `removed` never returns, even if an Add of the same id is concurrent.
- Recovery stack: go through valid rotations in canonical order. Cosigned with `old` in the stack: cut the stack before `old`, push the new key. Cosigned with `old` no longer there: push. Not cosigned: push.
- `recipients[e]` = every recipient of e in any `sealed` list of **any** frame in the input, void or not. `holders[e]` = that plus the authors of those frames. Being conservative here is the point: whoever might know a key makes the epoch unclean.

An epoch is **clean** when its holders are all in `members ∪ {current recovery key}`. A writer uses the lowest clean epoch whose key it has, and otherwise creates one with an `Epoch` operation.

### 4.6 Which data counts

`counts(F)` for a data frame F by computer d, in the resolution R of a set of frames:

1. If R has a base W and F precedes W: the answer is `counts(F)` in the resolution of W's own view.
2. Otherwise: d is a base member, or some valid `Add` of d precedes F; **and** F precedes every effective `Remove` of d.

### 4.7 Conventions for writers

- Every new epoch key is sealed to all remaining members, **including the author**, and to the current recovery key.
- `Add` seals every epoch key the signer has to the new computer.
- `RotateRecovery` seals every epoch key the signer has to the new recovery key. (The plan listed only the new epoch; without the older keys a new file could not read older data.)
- After receiving frames, an unlocked computer that holds an epoch key missing from some current principal writes a `Share`.

## 5. Operations

Data plaintext: `varint count`, then for each `u16 LE type ‖ varint length ‖ payload`. Types: 1 Set, 2 Trash, 3 Restore, 4 Purge, 5 FolderSet, 6 FolderTrash, 7 VaultSet, 8 PasswordSet. Payloads are postcard; a value is `u16 LE kind ‖ bytes` with kinds 0 Empty, 1 Text, 2 Secret, 3 UrlList, 4 Note, 5 SsoList. Unknown types and kinds are preserved exactly.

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
| Circular removals | Undefined in the plan. All in the circle are out (4.4) |
| Reset against a concurrent cosigned rotation | Plan rule 6 says Reset overrides everything it has not seen; 7.5 says a cosigned rotation retires the old key fully. The rotation wins, or a stolen old file could take over the vault |
| Concurrent Resets by different keys | The key closest to the first saved file wins, so a thief who rotated the recovery file cannot out-reset the user |
| Reset and removed ids | Rule 4 still holds: a Reset cannot list an id removed before it. "Take back control" gives this computer a new identity when needed |
| Epoch cleanliness | Counts authors as well as recipients, since an author knows the key |
