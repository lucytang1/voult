# Server architecture

The vault is the server-side identity and authorization boundary. The server
never receives a master password, plaintext vault, vault key, or derived key.

## Core API contracts

`POST /register` accepts a client-generated `vault_id`, ciphertext snapshot,
KDF metadata, `vault_verifier`, and optional password-wrapped vault-key
envelope. It creates the vault and establishes its session.

`POST /auth` accepts `{ vault_id, vault_verifier }`. On success it establishes
a session and returns only the vault's KDF, crypto-version, and encrypted
key-envelope metadata needed for client-side unlock.

`GET /session` returns `{ authenticated, vault_id, crypto_version }` after
validating that the session vault still exists.

`GET /get_vault` and `POST /update_vault` derive the vault exclusively from the
authenticated session. Updates use ciphertext-only version compare-and-swap.

`POST /logout` purges the current session. Google OAuth state, tokens, cloud
bindings, and Drive operations are likewise scoped to the authenticated
`vault_id`; provider account/email values are metadata only.

## Database at rest

`voult.db` is SQLCipher-encrypted (AES-256-CBC + HMAC-SHA512, page-level). The
key is a random 256-bit per-database secret in a 0600 `<db>.key` beside the file
(`voult.db.key`),
overridable with `DATABASE_KEY` (64 hex chars). `db::prepare` inspects the first
16 bytes before opening anything: missing → create a key and the database,
encrypted → load the key and probe the schema, plaintext → refuse. There is no
conversion path by design: this build runs on an empty slate, and a pre-change
database must be deleted by the operator.

The keyed pool disables SQLx statement logging (`sqlx_logging(false)`) because
SQLx logs the full `PRAGMA key` statement. `cipher_memory_security` and
`temp_store=MEMORY` are set on every pooled connection. Rotation is
`pass-manager --rekey-db` (export under a new key, verify, atomic swap, promote
`<db>.key.new`); `--db-status` prints the cipher/SQLite versions and key source
without any key material and is read-only. The server holds an exclusive
`<db>.lock` for its lifetime: a second server or `--rekey-db` refuses rather
than racing it. The data directory is 0700; the database, key files and
`session.key` are 0600.

## Response headers

`src/security_headers.rs` is the single policy source. It is applied as the
outermost Actix middleware in `main.rs`, so static HTML, API responses, CORS
preflights, and error responses all receive it. COOP/COEP remain
`same-origin`/`require-corp` for sqlite-wasm OPFS; the CSP pins Expo's one
inline hydration script by SHA-256, allows `wasm-unsafe-eval` and same-origin
workers for SQLite, and keeps scripts same-origin. HSTS and
`upgrade-insecure-requests` are emitted only when `VOULT_HTTPS=1`; the shipped
server binds loopback HTTP, so they are off by default.

Favicon responses (`GET /api/favicon`) carry their own
`Content-Security-Policy: default-src 'none'; sandbox` because the proxy can
return SVG and `DefaultHeaders` does not overwrite an existing header.

`apps/client/public/_headers` mirrors the TLS policy for static-host
deployments; it is copied into `dist/` but is not read by Actix.

## Logging

All server logging goes through the shared `crates/logger` crate: the default
`logger` instance or `Logger::create(context)`. `VOULT_LOG_LEVEL`
(`debug|log|warn|error`, default `log`) is the single minimum level. Lines are
written to stderr with a hardcoded context and an ISO 8601 UTC timestamp.

`logger::init()` installs the crate as the global `log` backend. Actix request
logs, SeaORM/SQLx records, and the `migration` crate therefore use the same
filter and formatter; `RUST_LOG` is ignored. Target-specific formatters clean up
noisy dependency records: `sqlx::query` uses the SQL summary as the message and
`rows_affected`/`rows_returned`/`elapsed`/`slow_threshold` as metadata, while
`actix_web::middleware::logger` uses `METHOD PATH STATUS` as the message and
connection/request details as metadata.

## Database model

The clean-start migration creates `vault`, `session`, `google_token`,
`cloud_binding`, `oauth_state`, and pending Google-token tables. There are no
account or ownership-join tables. Existing development databases are
intentionally incompatible and must be deleted and recreated before starting
the server.
