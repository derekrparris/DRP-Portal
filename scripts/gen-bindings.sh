#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerate the UniFFI Swift bindings and C header from the Rust crate.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GEN="$ROOT/apple/Packages/DRPFFI/Sources/DRPFFI/Generated"
INC="$ROOT/apple/Packages/DRPFFI/Sources/DRPFFIFFI/include"

cd "$ROOT/rust"
cargo build -p drp-ffi --lib
cargo build -p drp-ffi --bin uniffi-bindgen

mkdir -p "$GEN" "$INC"
./target/debug/uniffi-bindgen generate \
  --library target/debug/libdrp_ffi.dylib \
  --language swift \
  --out-dir "$GEN"

mv "$GEN/DRPFFIFFI.h" "$INC/DRPFFIFFI.h"
mv "$GEN/DRPFFIFFI.modulemap" "$INC/module.modulemap"
echo "==> bindings regenerated in $GEN and $INC"
