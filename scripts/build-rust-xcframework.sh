#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build drp_ffi for iOS device, iOS simulator and macOS, then package an
# xcframework for the DRPFFI Swift package.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/apple/Packages/DRPFFI/Binaries"
BUILD="$ROOT/rust/target"

cd "$ROOT/rust"

echo "==> building drp_ffi slices"
cargo build -p drp-ffi --lib --release --target aarch64-apple-ios
cargo build -p drp-ffi --lib --release --target aarch64-apple-ios-sim
cargo build -p drp-ffi --lib --release --target aarch64-apple-darwin

echo "==> packaging drp_ffi.xcframework"
rm -rf "$OUT/drp_ffi.xcframework"
mkdir -p "$OUT"
xcodebuild -create-xcframework \
  -library "$BUILD/aarch64-apple-ios/release/libdrp_ffi.a" \
  -headers "$ROOT/apple/Packages/DRPFFI/Sources/DRPFFIFFI/include" \
  -library "$BUILD/aarch64-apple-ios-sim/release/libdrp_ffi.a" \
  -headers "$ROOT/apple/Packages/DRPFFI/Sources/DRPFFIFFI/include" \
  -library "$BUILD/aarch64-apple-darwin/release/libdrp_ffi.a" \
  -headers "$ROOT/apple/Packages/DRPFFI/Sources/DRPFFIFFI/include" \
  -output "$OUT/drp_ffi.xcframework"

echo "==> done: $OUT/drp_ffi.xcframework"
