# voult-sync design

Moves frames. It never holds keys that open them, and trusts nothing it receives: every frame goes through the engine, which checks it. Plan sections 7.3 and 8. Toolkit facts: `docs/notes/iroh.md`.

## 1. Seam to the engine

```rust
pub trait Log: Clone + Send + Sync + 'static {
    /// Heads first, then a sample of older frames (section 2).
    fn have(&self) -> impl Future<Output = Vec<FrameHash>> + Send;
    /// Raw frames that are neither in `known` nor below it, parents first.
    fn missing(&self, known: Vec<FrameHash>) -> impl Future<Output = Vec<Vec<u8>>> + Send;
    /// Every hash held, admitted or pending.
    fn all(&self) -> impl Future<Output = HashSet<FrameHash>> + Send;
    fn get(&self, hashes: Vec<FrameHash>) -> impl Future<Output = Vec<Vec<u8>>> + Send;
    /// Answers after the frames are stored. `from` names the source, for the pending limit.
    fn receive(&self, from: String, frames: Vec<Vec<u8>>) -> impl Future<Output = Received> + Send;
}
pub struct Received { pub added: usize, pub waiting: usize }
```

`Peers` (a `tokio::sync::watch`) carries what the runtime may know while locked: vault tag, this computer's `net` key, the `net` ids of the other members, and a counter that goes up when the log grows. It is empty after a restart until the first unlock.

Vault tag: first 8 bytes, in hex, of `SHA-256("voult/1/tag" ‖ vault id)`. Device tag: the same over `vault id ‖ device id`.

## 2. Exchange, `voult/sync/1`

One bidirectional stream per connection. Messages: `u32 LE length ‖ postcard`, at most `MAX_PACK` plus 1 KiB.

```rust
enum Message { Have(Vec<FrameHash>), Frames(Vec<u8> /* pack */) }
```

- Both sides send `Have` at the start: all heads (at most 1,000), then frames at distances 1, 2, 4, 8, … back from the end of the canonical order. The sample keeps two logs that both moved on from sending each other everything.
- On `Have`: answer with `missing(known)` in packs. Nothing missing, nothing sent.
- When the local log grows, from whatever source: send `Have`-less `Frames` with what the peer is not known to have. Each side tracks, per connection, the hashes it received from and sent to the peer; frames the peer sent are not sent back.
- If received frames wait for unknown parents: send `Have` again, at most once a second.
- Frames the engine could not store (`Received::failed`) close the connection: the peer counts them as delivered.
- A malformed message closes the connection. No reply is owed to anything, so there is nothing to time out except the idle connection.

## 3. Local network

- One endpoint per process, with the `net` key as identity, bound to the addresses of real local-network interfaces only: not loopback, not point-to-point, not container or VPN interfaces; IPv4. Rebuilt when they change. Relays, port mapping, net report probes and DNS off.
- Discovery: `swarm-discovery` directly, dialling members at the addresses it reports, service name `voult`, `IpClass::V4Only`, on every bound interface. Announced only while **Sync on local networks** is on and a vault exists, or while joining is allowed.
- Limits of discovery, from reading `swarm-discovery` 0.6.6, which only a change to the crate would lift. It sends on the bound interfaces alone and joins the multicast group on each, so several networks work; but its receiving socket also joins on the default route's interface, even a VPN's (an IGMP report leaves there, and what arrives there is read; only addresses on our own links are dialled). Changes are seen by comparing addresses every 2 s: a device replaced between two looks, with the same address, keeps a socket without the membership until the next change. **Add on this network** keeps the interfaces it started with. At most 8 addresses.
- Only current members' `net` ids are accepted (`EndpointHooks`), incoming and outgoing. On every change of the member list, connections to ids that left are closed at once.
- Of two computers that see each other, the one with the smaller `net` id dials. A lost connection is dialled again after 1, 2, 4, … 60 s, at once when discovery reports the peer anew.
- `nearby` in the sync status is the number of peers that completed the exchange of `Have`.
- Two of our endpoints on one machine (tests) must work over a given address: `Lan::start` takes the interface list from a function that tests replace.

## 4. Joining

The state machines are pure: messages in, messages and events out, time and randomness passed in. Carriers move bytes.

```rust
Hello  { version: 1, session: [u8; 16], commitment: [u8; 32] }
Reply  { session, vault_id, e_pubs: DevicePubs, r_e: [u8; 32] }
Reveal { session, n_pubs: DevicePubs, n_name: String, r_n: [u8; 32] }
Welcome { session, frames: Vec<Vec<u8>> }      // several, `last: bool`
Refused { session, reason }
```

- `commitment = SHA-256("voult/1/join-commit" ‖ session ‖ n_pubs ‖ u32 len ‖ n_name ‖ r_n)`.
- `number = u64 BE(first 8 bytes of SHA-256("voult/1/join-number" ‖ encode(Hello) ‖ encode(Reply) ‖ encode(Reveal))) mod 1,000,000`, six digits. The encodings are the exact bytes sent.
- `N` keeps its device keys in memory. `E` checks the commitment, version, the name (unchanged by `normalize_name`, so 1 to 48 characters) before showing anything.
- **Welcome is not sealed.** It is the whole log. Its frames are public to every carrier anyway, data in them is encrypted, and the epoch keys travel in the `Add` frame, sealed to `n_pubs.kem`. (Plan 7.3 says "sealed"; sealing again would protect nothing.) Over the mailbox the frames travel as ordinary packs and `Welcome` is empty with `last: true`.
- **Both people-facing sides confirm.** `N` shows its number and asks "Does your other computer show this number, and did you press Allow there?". Only after **Yes** does it look at a `Welcome`. Without this step somebody on the network could answer `N` before the real computer does and lead it into a vault of their own. (Plan 7.3 had the comparison on `E` only.)
- `N` accepts when: the genesis hash is the `vault_id` of the `Reply` it showed the number for; `E` is a member; `N` is a member through an `Add` written by `E`; the epoch keys open; the password record is readable. Anything else is `JoinFailure::Mismatch`.

Attempts. Somebody in the middle can compute what number `E` would show as soon as they have the `Reply`, and drop the session if it does not fit, before the user ever sees a prompt. So **every `Reply` that does not end in Allow counts as a failure**, shown or not, and after three failures `E` answers nothing for 10 minutes. `N` likewise starts at most three sessions without the user pressing the button again. One session at a time at `E`; a second `Hello` is ignored, not queued. Sessions expire after 10 minutes, at either side.

`E` answers only while unlocked. A `Hello` that arrives while locked raises one notification and waits for up to 10 minutes.

Carriers:

- **Network**, ALPN `voult/join/1`: `E` announces service `voult-join` with a throwaway endpoint key for 10 minutes after **Add on this network**. `N` uses a throwaway key too, looks for the service, and dials what it finds. One stream, messages as in section 2. The existing computer counts a connection only once a whole message arrived on it, within 10 s.
- **Mailbox**: files `v1.<vault tag>.join.<session hex>.<n|e><counter>`. `N` finds vault tags from pack names and sends one `Hello` per tag; more than three tags is an error the user sees. Both sides look every 3 s while a session is open. While it waits, `N` also writes an empty `…join.<session>.a<counter>` every 10 s and deletes the one before. `E` ends a session whose `n` and `a` files are all gone, or whose counter has not moved for 40 s, and answers no request that stopped showing signs of life; so a computer that gave up or died holds up others for less than one look (60 s). Each side deletes its own files at the end; files older than an hour are deleted by whoever sees them. Ages are taken from the provider's clock: the newest `modified` time in the listing, or that of a file just written, stands for "now", never the local clock. `E` ignores sessions it has already answered. One it turned away because it was busy with another is looked at again once that one ends.
- **Junk.** Anybody who can write to the folder can add files. A file is taken for a message only if it decodes as one of its session; a request is at most 1 KiB; one look reads at most 64 files, and what was rejected is not read again. What remains, since such a writer can also delete and replace every file: they can stop joining over the mailbox (join on the same network, or take their access away); more than three vault tags stop the new computer; well-formed requests of their own count as attempts at `E`, three of which pause it; a file dated far ahead, where the provider lets the writer choose the date, makes every request look dead; many fresh junk requests delay a real one by one look per 64; the new computer downloads every pack of the vault that answers. None of this gets a computer in: the number check does that.

## 5. Mailbox

```rust
pub trait Mailbox: Send + Sync {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError>;   // id, name, size
    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError>;
    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError>;
    async fn delete(&self, id: &str) -> Result<(), MailboxError>;
}
enum MailboxError { SignIn, Offline, RateLimited(Option<Duration>), Gone, Full, Other(String) }
```

Implementations: `Folder` (a directory; tests and development), `Drive`, `Dropbox`. An enum dispatches between them; no trait objects.

**A file that does not download** (network error for it alone, cut short, listed but gone, a server error) does not fail the round: the others are read, ours are uploaded, and it is counted in `Outcome::unread`. It is tried again at once, then after 5 s doubling to 15 min. While there is one the state is `Waiting`, never `Synced`, since it may hold what we never got. A new computer joining leaves it out of the log. A restore has to look at `unread` itself. Eight network errors in a row end the round as offline.

A pack is refused before decoding if it holds more than `MAX_PACK / 128` pieces, more than real frames can make: a pack of one-byte pieces costs no memory instead of 150 MB.

`Folder` opens a file once, without following a link or waiting on a pipe, and judges what it opened.

Pack names: `v1.<vault tag>.<device tag>.<32 random hex>.pack`. Other names are ignored.

One round, a pure plan over (listing, what we know of each pack, our frames):

1. List. Forget packs that are gone.
2. Get every pack not read yet, at most four at a time, and hand its frames to the engine. Remember its frame hashes. A pack that does not decode is remembered as empty: it counts for nothing and is not fetched again.
3. Upload every frame we hold that no listed pack contains: our own at once, other computers' only if they were already missing in the previous round, so that two computers do not both upload the same news. Frames by a recovery key count as other computers'. Frames that arrive while a round runs take `Synced` back too. A pack whose frames the engine could not store is not remembered, and the round counts as failed. While any frame we hold is in no listed pack, the next round follows in 2 s and the state is not `Synced`: **`Synced` means a restore from the mailbox gets everything this computer holds.** Growth of the log takes `Synced` back at once; a routine round does not. A listed pack whose size or time changed is read again, and one that arrives shorter than listed is not remembered.
4. More than 50 packs with our device tag: upload one merged set, list again to see it, then delete the originals. A crash anywhere leaves duplicates, never a gap.

`Gone` on get means "list again". What is known about packs is kept in `state/mailbox` (hashes only) and may be lost without harm.

Packs over `MAX_PACK` are ignored, and at most 10,000 unread packs are fetched in one round, the rest in later rounds: a removed computer that is still signed in can slow the others down but not stop them. A folder with more than 100,000 files is an error.

When: 2 s after the log grew, on unlock, when the app gets focus, on network change, every 60 s while unlocked and every 5 min otherwise. Errors back off from 5 s to 15 min; `RateLimited` waits as told. `SignIn` stops until the user signs in again and is the only state that asks for attention.

## 6. Sign-in

System browser, authorisation code with PKCE (S256) and random `state`, answered on `127.0.0.1`: a random port for Google, one of 53117, 53118, 53119 for Dropbox, else Dropbox shows a code to paste. The listener accepts one request with the right `state`, answers with a small static page, and closes after 5 minutes. Tokens: refresh token sealed by the engine (`secret/mailbox`), access token in memory. Client ids come from `VOULT_GOOGLE_CLIENT_ID`, `VOULT_GOOGLE_CLIENT_SECRET` (Google requires it for desktop apps and says it is not a secret) and `VOULT_DROPBOX_APP_KEY` at build time, overridable at run time in debug builds. Without them the provider is not offered. Endpoints can be replaced in tests, which run against a local fake of both APIs.

Never logged: tokens, codes, file ids, file names, frame contents, computer names.
