#!/usr/bin/env bash
# Usage: run.sh [seconds per target] [targets...]   (four targets run at once)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
toolchain=nightly-2026-08-21
work=${FUZZ_TARGET_DIR:-/tmp/claude-1000/voult/fuzz-target}
export PATH="${CARGO_FUZZ_BIN:-/tmp/claude-1000/voult/tools/bin}:$PATH"
secs=${1:-60}
shift || true
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=($(cd "$here/fuzz_targets" && ls *.rs | sed 's/\.rs$//'))

cd "$here"
CARGO_BUILD_JOBS=6 cargo +$toolchain fuzz build --fuzz-dir "$here" --target-dir "$work"
bin=$work/x86_64-unknown-linux-gnu/release
mkdir -p "$work/logs" "$work/artifacts"

one() {
  local t=$1 max=4096
  case $t in
    pack_decode|frame_parse) max=8192 ;;
    member_insert) max=4096 ;;
    recovery_pdf|import_*) max=8192 ;;
    ops_decode) max=4096 ;;
  esac
  mkdir -p "$work/corpus/$t" "$work/artifacts/$t"
  # The first directory receives new inputs; the committed seeds stay as they are.
  "$bin/$t" "$work/corpus/$t" "$here/seeds/$t" -max_total_time="$secs" -max_len=$max \
    -rss_limit_mb=1024 -timeout=10 -print_final_stats=1 \
    -artifact_prefix="$work/artifacts/$t/" >"$work/logs/$t.log" 2>&1
  local rc=$?
  local first last execs
  first=$(grep -m1 'INITED' "$work/logs/$t.log" | grep -o 'cov: [0-9]* ft: [0-9]*') || first=none
  last=$(grep -E '^#[0-9]+' "$work/logs/$t.log" | tail -1 | grep -o 'cov: [0-9]* ft: [0-9]*') || last=none
  execs=$(grep -o 'number_of_executed_units: *[0-9]*' "$work/logs/$t.log" | grep -o '[0-9]*$') || execs=?
  echo "$t rc=$rc execs=$execs start[$first] end[$last]"
}
export -f one
export work here bin secs
printf '%s\n' "${targets[@]}" | xargs -P4 -I{} bash -c 'one {}'
