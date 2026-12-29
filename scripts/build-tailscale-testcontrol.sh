#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build libtailscale's tstestcontrol c-archive (a local test control server +
# DERP + STUN) and a tiny helper executable that runs it, so `drp-tailscale`
# integration tests can bring up a real tailnet offline.
#
# Output: vendor/build/tailscale-testcontrol/tstestcontrol-helper
#
# The helper is a separate process on purpose: the Go runtime of the test
# control server cannot share an address space with the Go runtime linked into
# drp-tailscale (duplicate runtime symbols, corrupted allocator state).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/vendor/libtailscale"
OUT="$ROOT/vendor/build/tailscale-testcontrol"

if [ ! -d "$SRC/tstestcontrol" ]; then
  echo "ERROR: $SRC/tstestcontrol not found — run scripts/build-tailscale.sh first" >&2
  exit 1
fi

if [ -z "${DEVELOPER_DIR:-}" ] && [ -d /Applications/Xcode.app/Contents/Developer ]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

mkdir -p "$OUT/include"

echo "==> building libtstestcontrol.a (macOS host)"
( cd "$SRC/tstestcontrol" && go build -buildmode=c-archive -o "$OUT/libtestcontrol.a" )
cp "$OUT/libtestcontrol.h" "$OUT/include/libtestcontrol.h"

echo "==> building tstestcontrol-helper"
clang -o "$OUT/tstestcontrol-helper" "$ROOT/scripts/tstestcontrol-helper.c" \
  -I"$OUT/include" "$OUT/libtestcontrol.a" \
  -framework Foundation -framework Security -framework IOKit

echo "==> done: $OUT/tstestcontrol-helper"
