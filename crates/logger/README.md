# `logger`

Small shared logger for the Voult daemon and its clients.

It exposes a default `logger` instance and `Logger::create(context)` for typed
app contexts. Every log call takes exactly two arguments: a message and
metadata. The API is modelled on Bluesky's logger, without Sentry support and
without its Sentry-specific metadata fields.

## Usage

```rust
use logger::{logger, Logger, Metadata, MetaValue, VoultContext};

// Default context ("logger")
logger.log("Starting", Metadata::new());

// Typed context
let sync = Logger::create(VoultContext::Sync);
sync.error(&err, Metadata::new());

// Metadata
logger.warn(
    "mailbox refused",
    logger::metadata! {
        "provider" => "drive",
        "status" => 409,
        "retryable" => false,
    },
);

// Error and unknown metadata arms
logger.error(
    &err,
    logger::metadata! {
        "pid" => pid,
        "cause" => MetaValue::error(&err),
        "raw" => MetaValue::unknown(&raw_status),
    },
);
```

`Logger` is a cheap `Copy` value. Creating one does not register anything; the
level filter is global. `Logger::create` is `const`, so a module can define:

```rust
use logger::{Logger, VoultContext, VoultLogger};

const LOG: VoultLogger = Logger::create(VoultContext::Daemon);
```

`error` accepts a string or any error type because both implement `Display`.

## Context types

`VoultContext` lists every context of the daemon and its clients, and
`VoultLogger` is `Logger<VoultContext>`. Dependency records that
arrive through the `log` facade use their `log` target as the context, because
they cannot supply a typed first-party context.

## Levels and filtering

| Level | Use |
|---|---|
| `debug` | Development-only detail |
| `log` | Production breadcrumbs |
| `warn` | Recoverable problems worth attention |
| `error` | Failures |

`VOULT_LOG_LEVEL` is the minimum printed level:

| `VOULT_LOG_LEVEL` | Printed |
|---|---|
| `debug` | `DEBUG`, `LOG`, `WARN`, `ERROR` |
| `log` (default) | `LOG`, `WARN`, `ERROR` |
| `warn` | `WARN`, `ERROR` |
| `error` | `ERROR` |
| `info` | alias for `log` |

The value is case-insensitive and trimmed. Unset means `log`. A set-but-empty
or unrecognised value prints one warning and falls back to `log`.

Call `logger::init()` once at the start. It is idempotent and returns the
effective filter.

## Metadata

`Metadata` is an ordered map of `&'static str` keys to `MetaValue`:

| TypeScript shape | Rust |
|---|---|
| `Serializable` | `MetaValue::Json(serde_json::Value)` |
| `Error` | `MetaValue::Error(String)` |
| `unknown` | `MetaValue::Unknown(String)` (Debug text) |

`metadata! { ... }` accepts common serializable values directly (`&str`,
`String`, `bool`, numeric primitives, `serde_json::Value`). For anything else:

- `MetaValue::json(value)` uses `serde_json::to_value`.
- `MetaValue::error(&e)` stores the error's `Display` text.
- `MetaValue::unknown(&value)` stores the value's `Debug` text.

## Output

All levels go to stderr. Events without metadata occupy one line; metadata
expands into an indented block:

```text
2026-10-27T18:08:01+00:00 WARN  (mailbox) the provider asked to wait {
  seconds: 30
}
2026-10-27T18:08:01+00:00 ERROR (daemon) failed to start the tray {
  pid: 1234
}
```

Format:

```text
<timestamp> <LEVEL padded to 5> (<context>) <message>
{
  <key>: <value>,
  ...
}
```

- Timestamps are ISO 8601 UTC, e.g. `2026-10-28T04:05:23+00:00`.
- The metadata block is omitted when empty. Each field is two-space indented,
  with a comma between fields and none after the last.
- String/text values are single-quoted and escaped. Numbers, booleans, and null
  are bare; JSON arrays/objects render compactly.
- Colour is applied to the whole prefix (timestamp, level, and context), never
  to the message or metadata, and only when stderr is a TTY.
  `NO_COLOR` or `TERM=dumb` disables it.
- Write failures are ignored; logging never panics.

## Global `log` backend

`init()` installs this crate as the global `log` backend. That makes dependency logs use the same
`VOULT_LOG_LEVEL` filter and output format. `log::Level::Info` is rendered as
`LOG`. Dependency `Debug`/`Trace` records are never written, whatever the level:
they repeat what passes through them (the app's text shaping logs every line it
draws). `debug` applies to first-party `Logger` calls.

Only one global `log` backend can exist. If another backend was installed
first, `init()` prints a warning and leaves it in place; direct `logger` /
`Logger::create` calls still work. `RUST_LOG` is not read.

## Security

The logger does not redact anything. Never log master passwords, vault keys,
wrapped key envelopes, verifiers, recovery keys/proofs, session cookies, OAuth
codes/tokens, request bodies, or plaintext vault data. Metadata is not exempt.
Third-party `info` logs may still include SQL text; keep that in mind before
logging anything through the facade.

## Tests

```sh
cd crates/logger
cargo test
```
