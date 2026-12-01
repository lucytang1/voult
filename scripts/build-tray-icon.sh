#!/usr/bin/env bash
# Render launcher/assets/voult-tray.svg → launcher/assets/voult.png.
#
# The artwork is drawn in a 28x36 unit page — 14x18 pt at 2x, which is what
# tray-icon wants: it scales every icon to 18 pt tall on macOS and derives the
# width from the aspect ratio (tray-icon 0.24, platform_impl/macos/mod.rs:296).
#
# The PNG is rendered at 4x that page (112x144 px) instead of 2x. Nobody gets a
# 144 px menu bar: every consumer downscales — Core Graphics to 36 device px on
# a Retina bar, GNOME's panel to roughly 16-32 px, GTK's appindicator likewise.
# Handing them 4x the target size is what makes those downscales smooth; a
# 1:1 bitmap keeps the stair-steps of a 36 px raster, which is the "pixelated"
# look the 28x36 export had. It costs ~40 KB in the binary.
#
# Requires Inkscape (the tool the artwork is edited in). The output is verified
# by scripts/check-tray-icon.mjs, which catches the export mistakes that
# silently break a template image: a painted-over crack and a background.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/launcher/assets/voult-tray.svg"
OUTPUT="$ROOT/launcher/assets/voult.png"
INKSCAPE="${INKSCAPE:-inkscape}"

if ! command -v "$INKSCAPE" >/dev/null 2>&1; then
  echo "error: $INKSCAPE not found — install Inkscape or set INKSCAPE=/path/to/inkscape" >&2
  exit 1
fi

if [[ ! -f "$SOURCE" ]]; then
  echo "error: missing source artwork: $SOURCE" >&2
  exit 1
fi

"$INKSCAPE" "$SOURCE" \
  --export-type=png \
  --export-filename="$OUTPUT" \
  --export-area-page \
  --export-width=112 \
  --export-height=144

node "$ROOT/scripts/check-tray-icon.mjs" "$OUTPUT"
echo "wrote $OUTPUT"
