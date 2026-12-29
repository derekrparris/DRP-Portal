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
cargo build -p drp-ffi --lib --release --target x86_64-apple-ios
cargo build -p drp-ffi --lib --release --target aarch64-apple-darwin

echo "==> lipo'ing the simulator slice (arm64 + x86_64)"
mkdir -p "$BUILD/sim-fat"
lipo -create \
  "$BUILD/aarch64-apple-ios-sim/release/libdrp_ffi.a" \
  "$BUILD/x86_64-apple-ios/release/libdrp_ffi.a" \
  -output "$BUILD/sim-fat/libdrp_ffi.a"

echo "==> packaging drp_ffi.xcframework"
rm -rf "$OUT/drp_ffi.xcframework"
mkdir -p "$OUT"
# Library-only: the C header + modulemap are owned by the DRPFFIFFI SPM target
# (Sources/DRPFFIFFI/include). Shipping the same module.modulemap inside the
# xcframework's Headers makes clang fail with "Build a shadowed submodule
# 'DRPFFIFFI'".
xcodebuild -create-xcframework \
  -library "$BUILD/aarch64-apple-ios/release/libdrp_ffi.a" \
  -library "$BUILD/sim-fat/libdrp_ffi.a" \
  -library "$BUILD/aarch64-apple-darwin/release/libdrp_ffi.a" \
  -output "$OUT/drp_ffi.xcframework"

echo "==> done: $OUT/drp_ffi.xcframework"
