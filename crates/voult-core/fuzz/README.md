# Fuzz targets for voult-core

Its own workspace (cargo-fuzz layout), so root builds never see it.

```sh
cargo install cargo-fuzz --locked --root /tmp/claude-1000/voult/tools   # once
./run.sh                        # all targets, 60 s each, four at a time
./run.sh 600 member_insert      # seconds, then targets
```

`run.sh` needs `nightly-2026-08-21`. Build output, working corpora, logs and
crash files go to `$FUZZ_TARGET_DIR` (default
`/tmp/claude-1000/voult/fuzz-target`, about 1 GiB): `corpus/<target>/`,
`logs/<target>.log`, `artifacts/<target>/`. Point `CARGO_FUZZ_BIN` at
cargo-fuzz's directory if it is elsewhere. A non-zero `rc` means a crash, hang
(10 s) or memory limit (1 GiB).

Replay or minimise a crash:

```sh
cargo +nightly-2026-08-21 fuzz run <target> <file>
cargo +nightly-2026-08-21 fuzz tmin <target> <file>
```

| Target | Input | Checks beyond "no panic" |
| --- | --- | --- |
| `frame_parse` | frame bytes | bytes kept exactly; also tried as genesis |
| `pack_decode` | pack bytes | re-encoding gives the input back |
| `ops_decode` | op list | our encoding is a fixed point |
| `member_insert` | script, see `step` in `src/lib.rs` | `Graph::load` equals one-by-one `insert`; removed devices are not members |
| `recovery_pdf` | PDF, also tried as a compressed stream | a parsed file rebuilds and reads back |
| `import_*` | export file (`import_1pux` also wraps it as `export.data`) | none |

`member_insert` is slow (signatures and the sanitizer). `cargo fuzz run -s none`
is faster, and the crate forbids `unsafe`, so little is lost.

`seeds/` is committed. Regenerate it from the real encoders and `../testdata`
with `cargo +nightly-2026-08-21 run --release --example gen_seeds` (frames from
a real vault differ on every run).
