# Server database encryption at rest (SQLCipher)

Status: plan · Worktree: `sqlite-file-encryption` · Date: 2026-12-01

---

# Part 1 — For humans

## What we're doing

The API server keeps its only database at `~/Library/Application Support/Voult/voult.db`
(dev: `apps/server/voult.db`). The *vault payloads* in it are AES-GCM ciphertext, but the
file itself is ordinary SQLite. Around those encrypted blobs sit the salt and KDF
profile, the password verifier, row counts, versions, timestamps, vault UUIDs, recovery
envelopes and challenges, cloud bindings — and OAuth access/refresh tokens in plaintext.

A copy of that one file is therefore two things at once: an offline oracle for guessing
the master password, and a live credential for the user's Drive/Dropbox backups. This
plan encrypts the file itself with SQLCipher, so the file becomes opaque to anyone who
has a copy but not the key.

**In scope:** the server's SQLite file, the key that unlocks it, key rotation, and the
file permissions around it.

**Out of scope:** the client's OPFS intent database (still plaintext metadata around
encrypted payloads — a separate plan), OAuth *client* secrets in `Resources/cloud.env`,
server backup tooling, and Windows builds.

**Fresh slate, on purpose.** This plan has no upgrade path. A database created before
this change is refused, not converted; a development machine deletes it. The project has
no releases and plan policy forbids backward compatibility. If an upgrade path is ever
wanted, it is a separate plan.

## What this actually buys — and what it doesn't

| Situation | Today | After |
|---|---|---|
| `voult.db` copied alone (support bundle, bug report, single-file backup, `scp`) | Full read: tokens, verifiers, metadata | Random bytes |
| Another local user on the machine | File is 0644 by default | Dir 0700, DB and key 0600 |
| Copy/image of the **whole** data directory | Full read | Key travels with it — **no gain** |
| Same-user malware, or root, while the server runs | Full read | No gain |
| A database left over from before this change | Fully readable | **Still readable until deleted** — this plan does not touch it |

So the honest claim is narrow: **a leaked database file stops being a credential dump.**
It is not a defence against local compromise, and the plan must never be described as
one. Whole-disk theft remains FileVault's job.

It does close one real existing exposure: the plaintext OAuth tokens in `cloud_token`
and `cloud_pending_token` become unreadable at rest, which was an open P1 in the roadmap.

## Why SQLCipher

Because it is already supported by the stack we have, not just because it is well known.
`sea-orm` 2.0.0-rc.34 exposes a first-class `sqlcipher_key` connection option, and
`libsqlite3-sys` can bundle SQLCipher 4.5.7 with the same feature-flag trick that
already bundles SQLite. No system library, no custom bindings, no new crypto code.

Rejected alternatives, with the reason they stay rejected:

- **SQLite3MultipleCiphers** — arguably nicer ciphers, but `libsqlite3-sys` has no
  feature for it; it would need a system build, `sqlite-unbundled`, and custom bindings.
- **Encrypting sensitive columns in application code** — leaves the file structure,
  row counts and most metadata readable; doesn't meet "encrypt the file", and creates a
  second key-management problem.
- **An encrypted disk image mounted at startup** — brittle launcher plumbing for a
  problem SQLCipher already solves.
- **Relying on FileVault alone** — no protection for copies, backups, or support
  bundles.

## The decisions

**Key custody.** A random 256-bit key per **database file**, stored as a 0600 `<db>.key`
beside it (e.g. `voult.db.key`), with `DATABASE_KEY` as an operator override. Two
database files — even in the same directory — get different keys, so losing, leaking or
rotating one never affects the other. Not derived from the master password: the server
must start unattended, and a raw random key skips PBKDF2 on every connection. The key is
a *storage* secret, unrelated to vault crypto.

**Fresh start only.** A plaintext `voult.db` is an error: the server stops, names the
file, and says this build does not convert it. It does not back it up, rewrite it, or
delete it. Same for an encrypted file with no usable key. There is no conversion code to
maintain, test, or get wrong.

**Rotation.** `--rekey-db` re-exports the database under a new key rather than rewriting
it in place, because an interrupted in-place rekey has no recovery path. A crash between
the database swap and the key-file swap repairs itself on the next start. The server
holds an exclusive lock on the database while it runs and rotation requires the same
lock, so the two can never overlap: rotation refuses while the server is running.

**Logging.** SQLx statement logging is turned off for the keyed connection. This is not
hygiene; it is correctness. SeaORM enables statement logging at `Info` by default and
SQLx logs the full `PRAGMA key` string, so the naive integration writes the key into
`server.log`. Proven in a throwaway spike.

**Permissions.** Data directory 0700; database, key and `session.key` 0600.

**No compatibility of any kind.** The schema and wire protocol do not change, but the
file format is new and one-way: an older binary cannot open the new file, and the new
binary does not open an old plaintext file.

## How it works, in one pass

After this change the database is a locked box. Its `<db>.key` file is the only key: 32 random
bytes, created on first run, never derived from the master password — the server has to
start without anyone typing anything.

Every startup answers one question first — *what is on disk?* — and that decides the
rest:

| What the server finds | What it does |
|---|---|
| No `voult.db` yet (first run) | Creates `<db>.key`, then a new encrypted database |
| An encrypted `voult.db` | Loads `<db>.key` and opens it |
| A plaintext `voult.db` | Stops, names the file, says this build does not convert it |
| An encrypted `voult.db` with no usable key | Stops and names the expected key file |

"Usable key" means `DATABASE_KEY` if the operator set it, otherwise `<db>.key` (or a
`<db>.key.new` left behind by an interrupted rotation). Startup never guesses, never
converts, and never deletes a database it did not create.

Once the file is open, the key and a few hardening settings are applied to every pooled
connection, and the first schema read fails immediately with a clear message if the key
is wrong — a bad key is caught at startup, not halfway through serving requests.

Rotation is the same idea with a second file: export the encrypted database under a new
key, swap the database, then promote `<db>.key.new` to `<db>.key`. If the process dies
between those two swaps, the next start tries the new key first and promotes it when it
opens the database.

From the client's point of view nothing changes: same endpoints, same schema, same
sessions. The macOS app build grows slightly.

## What operators need to know

- A fresh data directory is required. A pre-existing `voult.db` must be deleted by the
  operator; the server refuses it and offers no conversion.
- Back up `voult.db` **and** its key file (`voult.db.key`) together. One without the other
  is useless.
- Losing `<db>.key` loses the server's database: the vault rows cannot be reconstructed by
  the server. Startup will stop and say so rather than pretending the database is new.
- A downgrade to a pre-SQLCipher build is not supported; the file would be unreadable.
- Stop the server before `--rekey-db`; the command refuses while the server holds the
  database lock. `--db-status` is read-only and works while the server runs.
- Debug logs are safe to share: the key never enters them.
- The release build on macOS uses CommonCrypto, so the shipped binary gains no OpenSSL
  dependency. Linux development needs OpenSSL headers at build time.

## Residual risks

Key loss; whole-directory compromise; same-user access while running; a pre-change
database left on disk (still readable until deleted); a future `sqlx`/`libsqlite3-sys`
bump splitting the dependency graph. Each has a mitigation or an explicit acceptance
recorded in the agent section.

---

# Part 2 — For agents

Read `A0` before touching code; it contains the rules that are easy to violate and
expensive to get wrong.

## A0. Ground rules (read first)

1. **Zero-knowledge boundary is unchanged.** The database key is a per-install storage
   secret. It must never leave the server process, never be sent in a response, never be
   logged, and never be derived from vault material.
2. **No backward compatibility, at all.** Do not write conversion code, plaintext
   export, `.bak` handling, or any "upgrade an existing database" path. The change runs
   on an empty slate. A plaintext `voult.db` is an error, not an input. This is the
   project's ultimatum rule; do not soften it with a fallback.
3. **Never generate a key for an existing non-empty database.** Key generation happens
   only for a missing or 0-byte file. If a non-empty file cannot be opened with an
   available key, abort; do not delete, rename, or recreate it.
4. **`sqlx_logging(false)` on the keyed connection is load-bearing.** SQLx logs the full
   `PRAGMA key = ...` statement; SeaORM turns statement logging on by default at `Info`.
5. **Never format or log `sea_orm::ConnectOptions`.** Its derived `Debug` includes
   `sqlcipher_key` (`sea-orm/src/database/mod.rs:90`). `DbKey` must have a hand-written
   redacted `Debug`.
6. **The key pragma value is quoted.** `PRAGMA key = "x'<hex>'"`. The bare blob form
   `PRAGMA key = x'<hex>'` is a SQLite syntax error (verified).
7. **No schema change, no migration file, no wire change.** Do not touch anything under
   `apps/server/migration/src/`, `packages/vault-core`, `apps/client`, `apps/extension`,
   endpoint payloads, or `cloud/package.rs`.
8. **No new CLI dependency.** One `std::env::args().nth(1)` match is enough.
9. Every phase must leave the tree compiling and runnable.

## A1. Verified environment facts

Versions in `apps/server/Cargo.lock`: `sea-orm 2.0.0-rc.34`, `sqlx 0.8.6`,
`libsqlite3-sys 0.30.1`.

- `sea_orm::ConnectOptions::sqlcipher_key()` exists (`sea-orm/src/database/mod.rs:354`)
  and the SQLite connector forwards it as `sqlx_opts.pragma("key", value)`
  (`sea-orm/src/driver/sqlx_sqlite.rs:69-70`).
- `ConnectOptions::new()` defaults to `sqlx_logging: true` at `LevelFilter::Info`;
  `disable_statement_logging()` is applied only when it is false
  (`sea-orm/src/driver/sqlx_sqlite.rs:70-76`).
- SQLx reserves the `key` pragma as the first statement on every connection
  (`sqlx-sqlite-0.8.6/src/options/mod.rs:124-125`) and emits pragmas in insertion order.
- `libsqlite3-sys 0.30.1` features: `bundled-sqlcipher` (implies `bundled`) and
  `bundled-sqlcipher-vendored-openssl`. Bundled SQLCipher reports `4.5.7 community`,
  SQLite base `3.45.3`. Plain bundled SQLite would be `3.46.0`.
- Apple targets use `SQLCIPHER_CRYPTO_CC` (Security/CoreFoundation) unless `OPENSSL_DIR`
  is set (`libsqlite3-sys-0.30.1/build.rs:143-222, 310-313`). Non-Apple Unix links
  `-lcrypto`, so Linux builds need OpenSSL headers.
- `build.rs` sets `-DSQLITE_HAS_CODEC` and `-DSQLITE_TEMP_STORE=2` for
  `bundled-sqlcipher` (`build.rs:143-145`).
- Startup creates the DB connection once, before the `HttpServer::new` closure, then
  runs `Migrator::up` (`apps/server/src/main.rs:215-219`).

## A2. Files to touch

**New**

| File | Contents |
|---|---|
| `apps/server/src/db/key.rs` | `DbKey`, hex parse/format, redacted `Debug`, env/file resolution, atomic 0600 write, `<db>.key.new` reconciliation |
| `apps/server/src/db/file.rs` | `inspect()`, `sqlite_file_path()`, `count_rows()`, keyed `open_keyed()`/`probe()`/`export_with_key()` + verification |

**Edit**

| File | Change |
|---|---|
| `apps/server/src/db.rs` → `apps/server/src/db/mod.rs` | keep the `DbPool` alias; add `prepare()` state machine, `DbLock`/`acquire_lock()`, stale-temp cleanup, keyed `establish_connection()`, `--db-status`, `--rekey-db` |
| `apps/server/src/main.rs` | private data dir, CLI modes, acquire the database lock, `db::prepare()` before `establish_connection` |
| `apps/server/src/config.rs` | `ENV_DATABASE_KEY`, `ensure_private_data_dir()`/`ensure_private_file()`, doc table row |
| `apps/server/Cargo.toml` | `libsqlite3-sys = { version = "0.30.1", features = ["bundled-sqlcipher"] }`; `sqlx = { version = "0.8.6", default-features = false, features = ["runtime-tokio", "sqlite"] }` (only for the rotation export/verify path); comment that both versions must track `sqlx-sqlite` |
| `.gitignore`, `apps/server/.gitignore` | `*.db.key`, `*.db.key.new`, `*.db.key.tmp`, `*.rekey-tmp`, `*.db.lock` |
| `.env.example`, `README.md` | `DATABASE_KEY`, fresh-slate + key/backup notes |
| `AGENTS.md`, `apps/server/architecture.md` | at-rest storage + the logging gotcha |
| `SECURITY_AND_FEATURE_ROADMAP.md` | P1 evidence + changelog |

**Do not touch:** `apps/server/migration/src/m2026*`, `packages/vault-core/**`,
`apps/client/**`, `apps/extension/**`, endpoint payloads, `apps/server/src/cloud/package.rs`,
`PACKAGE_FORMAT_VERSION`, `session_auth.rs`, cookie semantics.

## A3. Key type and format

```rust
// apps/server/src/db/key.rs
pub struct DbKey([u8; 32]);

impl DbKey {
    pub fn generate() -> Self;                          // rand::thread_rng (already a dep)
    pub fn from_hex(s: &str) -> Result<Self, KeyError>; // exactly 64 hex chars, case-insensitive
    pub fn to_hex(&self) -> String;                     // file format only
    pub fn pragma_value(&self) -> String;               // format!("\"x'{hex}'\"")
}

impl fmt::Debug for DbKey { /* "DbKey(<redacted>)" */ }
```

- File format: 64 lowercase hex chars plus `\n`. Mode 0600.
- `DATABASE_KEY` accepts the same 64 hex chars, trimmed, case-insensitive. If set but
  invalid: abort startup. Never fall back to a file.
- No `Display`, no `Serialize`, no `Clone` into anything formattable.
- Key file path: `<db>.key` appended to the database path (dev:
  `apps/server/voult.db.key`; prod: `~/Library/Application Support/Voult/voult.db.key`).
  It is scoped to the database **file**, not its directory: `/x/one.db` and `/x/two.db`
  use `/x/one.db.key` and `/x/two.db.key`, so two databases never share a key or a
  rotation.
- Initial creation: write with `OpenOptions::create_new(true).mode(0o600)`, `sync_all`.
  On `AlreadyExists`, re-read the file (retrying briefly for an in-flight write) instead
  of overwriting; if it is still unreadable, exit with "another Voult process is still
  writing the database key".
- Rotation uses `<db>.key.new` beside it.

## A4. Resolution matrix

Candidate order: `DATABASE_KEY` (if set) → `<db>.key.new` → `<db>.key`. If the env var is
set, files are ignored entirely (no fallback). File states come from `inspect()`:

- missing or 0 bytes → `Missing`
- first 16 bytes == `b"SQLite format 3\0"` → `Plaintext`
- otherwise → `Encrypted` (a garbage file lands here; the probe produces the error)

| DB file | Key available | Action |
|---|---|---|
| Missing | env | use env key; write no file |
| Missing | file | use it |
| Missing | none | generate → write `<db>.key` 0600 (must succeed) → create |
| Encrypted | env/file | open, probe, run migrations |
| Encrypted | none | **abort** naming the DB and the expected key path |
| Plaintext | any | **abort**: "existing plaintext database; this build does not convert it" |
| any | env set but invalid | **abort** (config error) |

`<db>.key.new` reconciliation (only when the env var is unset): if it exists, try it
first. Opens the DB ⇒ promote it to `<db>.key` (fsync dir). Fails ⇒ delete it and use
`<db>.key`. Both fail ⇒ abort and keep both files.

## A5. Startup sequence

1. `config::load_dotenv()`, `logger::init()`, `Environment::from_env()` (existing order).
2. `config::ensure_private_data_dir()`: `create_dir_all(voult_data_dir())` then chmod
   0700. Call immediately after step 1, before `database_url()` creates the directory.
3. `let database_url = config::database_url(env);`
4. Run mode only: `let _lock = db::acquire_lock(&database_url)?.ok_or(NoDatabaseFile)?`
   (a no-op returning `Ok(None)` for `:memory:`) and hold it for the server's lifetime.
   It is an exclusive `flock` on `<db>.lock`; a second server or `--rekey-db` gets
   `DbInitError::DatabaseInUse`. Then `db::cleanup_stale_rotation_temp(&database_url)`
   — a `<db>.rekey-tmp` is only stale once the lock is held.
5. `let prepared = db::prepare(&database_url).await?` (`key::from_env()` is read inside;
   tests use `prepare_with_key(url, env_key, reconcile)` directly):
   - `sqlite_file_path(&url) -> Option<PathBuf>` (`None` for `:memory:`); handle
     `sqlite:///abs`, `sqlite://rel`, and an optional `?query`; no percent-decoding.
   - `let state = inspect(path)`.
   - `Plaintext` ⇒ return `Err(DbInitError::PlaintextDatabase(path))` **before touching
     permissions or anything else**. Do not convert, back up, chmod, delete, or generate
     a key.
   - Resolve the key per A4 using `state`; the matrix never generates a key for
     `Plaintext`. When `DATABASE_KEY` is set and a key file exists, warn that the file
     is ignored.
   - `Missing` ⇒ create the DB file with `OpenOptions::mode(0o600)` **before** SQLite
     opens it.
   - Chmod an existing encrypted DB/key to 0600.
   - Return `PreparedDatabase { key: Option<DbKey>, source: Option<KeySource> }`.
6. `db::establish_connection(&database_url, prepared.key.as_ref()).await?` (A6).
7. `Migrator::up(&db, None).await` (unchanged).
8. Continue with the existing startup.

Any failure before step 8: log one `error` line via `crates/logger` (no key bytes) and
exit non-zero so the launcher shows `Crashed`. No `.bak`, no `.enc-tmp`; the only
long-lived extra file is `<db>.lock` (0600, empty, never unlinked — unlinking a lock file
while another process may open it is racy). `--db-status` does **not** take the lock and
resolves keys with `reconcile = false`, so it never promotes `<db>.key.new`, deletes it, or
chmods anything.

## A6. Keyed connection

```rust
// apps/server/src/db/mod.rs
pub async fn establish_connection(
    database_url: &str,
    key: Option<&DbKey>,
) -> Result<DatabaseConnection, DbErr> {
    let mut opts = sea_orm::ConnectOptions::new(database_url);
    if let Some(key) = key {
        opts.sqlcipher_key(key.pragma_value())
            // Load-bearing: SeaORM enables SQLx statement logging at Info by default,
            // and SQLx logs the full `PRAGMA key = "x'…'"` text.
            .sqlx_logging(false)
            .map_sqlx_sqlite_opts(|o| {
                o.pragma("cipher_memory_security", "ON") // zero freed pages
                 .pragma("temp_store", "MEMORY")         // no plaintext temp spill
            });
    }
    let db = Database::connect(opts).await?;
    if key.is_some() {
        // SQLx opens lazily and the connect-time PRAGMAs do not read page 1, so a
        // wrong key would fail later inside Migrator::up with an opaque message.
        db.query_one(Statement::from_string(
            DbBackend::Sqlite, "SELECT count(*) FROM sqlite_master".into())).await?;
    }
    Ok(db)
}
```

- Keep SeaORM's SQLite default of one pooled connection; do not set `max_connections`.
- `sqlx_logging(false)` must apply to every keyed pool. Tests that use `:memory:` may
  pass `None` and keep defaults.
- `PRAGMA key` ordering is guaranteed by SQLx; `map_sqlx_sqlite_opts` appends after it.

## A7. Refusals (exact behaviour)

- Plaintext DB: `DbInitError::PlaintextDatabase(path)` → log
  `refusing to open plaintext database at <path>; this build requires an encrypted
  database and does not convert. Delete it (or point DATABASE_URL elsewhere) and restart.`
  Exit 1. The file is not opened for writing, renamed, or deleted.
- Encrypted DB with no key: name the DB, the expected key path (`<db>.key`) and
  the `DATABASE_KEY` alternative. Exit 1.
- Encrypted DB with a key that does not open it: the schema probe fails with a message
  covering both "wrong key" and "not a SQLCipher database". Exit 1. Keep both files.

## A8. CLI modes

Parsed in `main()` before Actix starts, after dotenv/logger/env. No new dependency.

- `pass-manager --db-status` — read-only. Prints DB path, state, `cipher_version`,
  `sqlite_version`, key source (`env`/`file`), `COUNT(*) FROM vault`, applied migration
  count (missing tables count as 0). Never the key, never mutates files, takes no lock,
  so it works while the server is running.
- `pass-manager --rekey-db` — refuses immediately if `DATABASE_KEY` is set (this command
  only manages the file), then requires the exclusive `<db>.lock` — a running server
  fails with `DatabaseInUse` instead of having its file swapped underneath it. Then:
  1. remove a stale `<db>.rekey-tmp` (we hold the lock);
  2. generate `K2`, write `<db>.key.new` (0600, fsync); also `<db>.rekey-tmp` is created
     0600 via `create_new`;
  3. export the keyed DB to `<db>.rekey-tmp` under `K2`; verify: `PRAGMA cipher_version`
     non-empty, `PRAGMA integrity_check` = `ok`, `sqlite_master` `(type, name)` set
     matches, `COUNT(*)` matches for `vault` and `seaql_migrations`;
  4. `fs::rename(rekey-tmp, db)`; fsync dir;
  5. `fs::rename(<db>.key.new, db.key)`; fsync dir.
  Crash between 4 and 5 is repaired by A4's `.new` reconciliation.
- Extra arguments ⇒ usage on stderr, exit 2. `--help` / `-h` ⇒ usage on stdout, exit 0.

## A9. Logging and permissions

Logging:

- `DbKey` has only the redacted `Debug`.
- Never log `ConnectOptions` or any string containing `PRAGMA key`.
- Startup may log only the key source: `Database encrypted with SQLCipher, key from file`.
- Errors name the DB path and key source, never the value or a prefix.
- Acceptance: with `VOULT_LOG_LEVEL=debug`, the log contains zero occurrences of the hex
  and of `x'<hex>'`.

Permissions (Unix only; the repo already uses `PermissionsExt`):

- `voult_data_dir()` → 0700, even if it already existed (warn on failure, continue).
- `voult.db`, `voult.db.key`, `voult.db.key.new`, `session.key`, `.env` → 0600.
- Create the DB file with `OpenOptions::mode(0o600)` before SQLite opens it, then chmod
  pre-existing files.

Engine notes to confirm at runtime: `sqlite_version()` is `3.45.3`, page size 4096,
journal mode `delete` (SQLx never sets WAL), header is not SQLite. The first build
compiles the amalgamation once; no KDF cost per connection because the key is raw.

## A10. Phases and acceptance

Each phase must compile and leave the app runnable.

### M0 — Engine swap and pure helpers (behaviour unchanged)

Add the two dependencies; `cargo build` and `cargo test` in `apps/server`; verify
`PRAGMA cipher_version` reports 4.x. Add `db/key.rs` and `db/file.rs` with pure helpers
(`from_hex`, `pragma_value`, `inspect`, `sqlite_file_path`) and unit tests. Do not wire
into `main.rs`. The tree still opens plaintext DBs exactly as before.

**Accept:** tests green; existing dev DB opens; no file-format change.

### M1 — Encryption on, fresh databases only

Wire `prepare()`, key custody, keyed connection, permissions, and the plaintext refusal.

**Accept (manual):**

1. Fresh DB: remove the data dir, start, register a vault, restart, log in.
   `xxd -l 16 voult.db` ≠ `SQLite format 3`; `stat -c '%a'` (Linux) / `stat -f '%Lp'`
   (macOS) → dir 700, db and key 600.
2. Plaintext DB: create one with an older build (or a plain `sqlite3` file shaped like
   the schema) → start → exit non-zero with the refusal message; `sha256sum` unchanged;
   no `<db>.key` created; nothing renamed or deleted.
3. Log hygiene: `VOULT_LOG_LEVEL=debug`, login + one write, then
   `grep -F "$(cat voult.db.key)" <log>` and `grep -F "x'$(cat voult.db.key)'" <log>` → zero hits.
4. Wrong key: replace `<db>.key` with another valid key → startup exits with the
   key-mismatch message; `sha256sum voult.db` unchanged; no new DB created.
5. Missing key: move `<db>.key` away → startup exits naming the expected path; DB hash
   unchanged.
6. `strings voult.db | grep -i '<known refresh token or vault id>'` → nothing.

### M2 — Key lifecycle and crash safety

`--rekey-db`, `--db-status`, `.new` reconciliation.

**Accept:**

1. `--rekey-db` → new `<db>.key`; old key no longer opens; server starts; vaults log in;
   `<db>.key.new` and `*.rekey-tmp` absent.
2. Crash between DB swap and key promotion (leave `<db>.key.new` = new key, DB already
   rekeyed): next start promotes and serves.
3. Crash before the swap (`<db>.key.new` present, DB under the old key): next start
   deletes `.new`, uses `<db>.key`, serves.
4. `--db-status` prints the fields and no key material, works while the server runs, and
   does not promote a pending `<db>.key.new`; `--rekey-db` with `DATABASE_KEY` set refuses
   with guidance.
5. With a server running: `--rekey-db` and a second server both exit 1 with
   `DatabaseInUse`; after the server stops, `--rekey-db` succeeds.
6. A stale `<db>.rekey-tmp` is removed on the next server start (after the lock is held).

### M3 — Hardening, docs, release gate

**Accept:**

1. Tests from A11 exist and pass.
2. macOS release build: `otool -L` on the server binary shows no `libssl`/`libcrypto`;
   `find build/Voult.app -name '*.db' -o -name '*.db.key'` is empty.
3. `cargo tree -i libsqlite3-sys` shows one version.
4. Docs in A12 updated; roadmap P1 evidence cites this work (tokens at rest covered,
   backup/retention still open); changelog entry added.
5. M1/M2 checklist re-run once on the release build.

## A11. Tests

Unit:

- hex: 64 valid (upper/lower), 63/65/`0x`/spaces/empty invalid;
- `DbKey` `Debug` never contains the hex;
- `sqlite_file_path`: absolute, relative, query string, `:memory:`;
- `inspect`: missing, empty, SQLite magic, random 16 bytes;
- `pragma_value` shape includes both double quotes;
- `create_file` adopts an existing key (no overwrite) and leaves mode 0600.

Integration (tempdir, real SQLCipher):

- fresh temp path → `prepare()` creates an encrypted DB and `<db>.key`;
- plaintext file → `prepare()` returns `PlaintextDatabase`, leaves the file
  byte-identical, creates no key;
- wrong key leaves the file byte-identical;
- env override (`prepare_with_key(..., Some(key), ...)`) creates/opens with no `<db>.key`;
- lock exclusion: second `acquire_lock` → `DatabaseInUse`; succeeds after drop;
- rekey refuses while the lock is held and succeeds after release;
- read-only resolution (`reconcile = false`) leaves a pending `<db>.key.new` in place;
- `count_rows` treats a missing table as 0;
- rotation: new key reads, old key fails;
- `PRAGMA integrity_check` returns `ok`.

Log test: connect with a fixed key under a capturing logger and assert no record
contains the hex — covering `establish_connection`, `file::probe`, and
`file::export_with_key`/`verify_copy`. `log::set_boxed_logger` is process-global — put it
behind a `Once`/mutex and keep it in one test module.

## A12. Documentation and ignore files

- `README.md`: `DATABASE_KEY` row, `<db>.key` in the storage table, fresh-slate note
  ("pre-existing databases are refused, not converted"), "back up the DB and its key
  together".
- `.env.example`: commented `DATABASE_KEY`, `openssl rand -hex 32`.
- `apps/server/src/config.rs`: header table row.
- `AGENTS.md`: env paragraph + a gotcha bullet covering rules A0.2–A0.5.
- `apps/server/architecture.md`: short "at rest" subsection.
- `SECURITY_AND_FEATURE_ROADMAP.md`: evidence for the P1 items; changelog.
- `.gitignore`, `apps/server/.gitignore`: `*.db.key`, `*.db.key.new`, `*.db.key.tmp`,
  `*.rekey-tmp`, `*.db.lock`.

## A13. Assumptions

- Empty slate: no pre-existing server database is converted, read, or preserved. A
  plaintext DB is refused (A7). This is the project's no-compatibility rule.
- Targets macOS arm64 (release) and Linux dev; `bundled-sqlcipher` is Unix-only. If
  Windows ever matters, switch to `bundled-sqlcipher-vendored-openssl`.
- Production `DATABASE_URL` is a filesystem path; `:memory:` is tests only.
- One server process per DB is enforced by the exclusive `<db>.lock` (advisory `flock`).
  Requires Rust ≥ 1.89 for `File::try_lock` (CI uses stable; the migration crate's MSRV is
  unaffected).
- Key scope: one key per database file (`<db>.key`), not per machine or directory. Two
  vaults inside one database share the file key; their payloads keep their own vault keys.
- No legacy SQLCipher v1–v3 files exist; all new files use v4 defaults.

## A14. Spike evidence (2026-12-01, throwaway crate, same crate versions)

- `libsqlite3-sys 0.30.1` `bundled-sqlcipher` unified with `sqlx 0.8.6` `bundled`;
  `PRAGMA cipher_version` → `4.5.7 community`.
- `PRAGMA key = "x'<hex>'"` opens a database; `PRAGMA key = x'<hex>'` is a **syntax
  error**; a passphrase would invoke PBKDF2 256000×.
- `ATTACH … KEY "x'…'"` + `sqlcipher_export()` copies a **keyed** database into a new
  file under a different key (the rotation primitive, not an upgrade path). Verified:
  the new key reads the rows, the old key fails, the header is not SQLite, and
  `PRAGMA integrity_check` returns `ok`.
- Wrong key: connect succeeds (lazy), the first schema query fails. Plaintext DB opened
  with a key also fails — hence the header sniff before opening.
- In-place `PRAGMA rekey` works and the new key reads; deliberately not used.
- **With SQLx statement logging at `Info` (SeaORM default) the record contains the full
  `PRAGMA key = "x'2dd2…'"`; with `disable_statement_logging()` no record contains it.**
- Engine base becomes SQLite 3.45.3; no feature regression for this schema.
