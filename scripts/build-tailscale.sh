#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build libtailscale (Go c-archive of tsnet) for the three DRP Portal slices,
# package Tailscale.xcframework with a privacy manifest, and verify the result.
#
# Slices: ios-arm64 (device), ios-arm64-simulator, macos-arm64.
# The xcframework is unsigned (the app signs on embed) and contains no symlinks.
# Output: apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION_FILE="$ROOT/vendor/libtailscale.version"
SRC="$ROOT/vendor/libtailscale"
BUILD="$ROOT/vendor/build/tailscale"
OUT="$ROOT/apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework"
HEADERS="$ROOT/apple/Packages/DRPTailscale/Sources/TailscaleFFI/include"
PRIVACY="$ROOT/scripts/PrivacyInfo.xcprivacy"
REPO_URL="https://github.com/tailscale/libtailscale.git"

# Deployment floors for the Go archive (see Makefile in libtailscale).
IOS_MIN="${IOS_MIN:-18.0}"
MACOS_MIN="${MACOS_MIN:-15.0}"

PIN="$(grep -v '^[[:space:]]*#' "$VERSION_FILE" | grep -v '^[[:space:]]*$' | head -1 | tr -d '[:space:]')"
if [ -z "$PIN" ]; then
  echo "ERROR: no commit pin found in $VERSION_FILE" >&2
  exit 1
fi
echo "==> libtailscale pin: $PIN"

if [ -z "${DEVELOPER_DIR:-}" ] && [ -d /Applications/Xcode.app/Contents/Developer ]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

# ---------------------------------------------------------------------------
# 1. Fetch / check out the pinned libtailscale source into vendor/libtailscale
#    (gitignored; regenerated on demand).
# ---------------------------------------------------------------------------
if [ ! -d "$SRC/.git" ]; then
  echo "==> cloning libtailscale"
  rm -rf "$SRC"
  mkdir -p "$(dirname "$SRC")"
  git clone --filter=blob:none "$REPO_URL" "$SRC"
fi
if [ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)" != "$PIN" ]; then
  echo "==> checking out $PIN"
  git -C "$SRC" fetch --depth 1 origin "$PIN" 2>/dev/null || git -C "$SRC" fetch origin
  git -C "$SRC" checkout --detach --force "$PIN"
  git -C "$SRC" clean -fdx
fi
if [ "$(git -C "$SRC" rev-parse HEAD)" != "$PIN" ]; then
  echo "ERROR: $SRC is not at $PIN" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. Apply DRP Portal's local patches to the pinned source, then build the
#    three c-archives.
# ---------------------------------------------------------------------------
echo "==> applying DRP Portal patches to libtailscale"
python3 "$ROOT/scripts/libtailscale-patches/apply.py" "$SRC"

echo "==> go mod download"
( cd "$SRC" && go mod download )

rm -rf "$BUILD"
mkdir -p "$BUILD"

# The public C API header is the hand-written wrapper at the repo root
# (tailscale.h). The cgo build also emits a generated header next to each
# archive with the Tsnet* symbols; we ship the public wrapper header.
PUBLIC_HEADER="$SRC/tailscale.h"
if [ ! -f "$PUBLIC_HEADER" ]; then
  echo "ERROR: public header $PUBLIC_HEADER not found" >&2
  exit 1
fi

echo "==> building macOS arm64 slice"
( cd "$SRC" && make MACOS_TARGET="$MACOS_MIN" libtailscale.a )
cp "$SRC/libtailscale.a" "$BUILD/libtailscale_macos_arm64.a"

echo "==> building iOS device slice (arm64)"
( cd "$SRC" && make libtailscale_ios.a )
cp "$SRC/libtailscale_ios.a" "$BUILD/libtailscale_ios_arm64.a"

echo "==> building iOS simulator slice (arm64 + x86_64, lipo'd)"
( cd "$SRC" && make libtailscale_ios_sim_arm64.a )
( cd "$SRC" && make libtailscale_ios_sim_x86_64.a )
lipo -create \
  "$SRC/libtailscale_ios_sim_arm64.a" \
  "$SRC/libtailscale_ios_sim_x86_64.a" \
  -output "$BUILD/libtailscale_ios_simulator.a"

# ---------------------------------------------------------------------------
# 3. Package the xcframework.
# ---------------------------------------------------------------------------
echo "==> packaging Tailscale.xcframework"
mkdir -p "$HEADERS"
cp "$PUBLIC_HEADER" "$HEADERS/tailscale.h"
cat > "$HEADERS/module.modulemap" <<'MODULEMAP'
module TailscaleFFI {
    header "tailscale.h"
    export *
}
MODULEMAP

rm -rf "$OUT"
mkdir -p "$(dirname "$OUT")"
xcodebuild -create-xcframework \
  -library "$BUILD/libtailscale_ios_arm64.a" \
  -headers "$HEADERS" \
  -library "$BUILD/libtailscale_ios_simulator.a" \
  -headers "$HEADERS" \
  -library "$BUILD/libtailscale_macos_arm64.a" \
  -headers "$HEADERS" \
  -output "$OUT"

# ---------------------------------------------------------------------------
# 4. Inject the privacy manifest into every slice (ITMS-91053).
# ---------------------------------------------------------------------------
echo "==> injecting PrivacyInfo.xcprivacy"
while IFS= read -r slice; do
  cp "$PRIVACY" "$slice/PrivacyInfo.xcprivacy"
done < <(find "$OUT" -mindepth 1 -maxdepth 1 -type d)

# ---------------------------------------------------------------------------
# 5. Validate (the six upload-time checks).
# ---------------------------------------------------------------------------
bash "$ROOT/scripts/validate-tailscale-xcframework.sh"

echo "==> done: $OUT"
