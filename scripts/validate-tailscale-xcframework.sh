#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Validate Tailscale.xcframework against the App Store upload-time checks.
# Exit 0 = valid, 1 = validation failed.
#
# The six checks:
#   1. all three slices present (ios-arm64, ios-arm64_x86_64-simulator, macos-arm64)
#   2. no symlinks inside the xcframework
#   3. PrivacyInfo.xcprivacy present in every slice
#   4. Info.plist present at the xcframework root
#   5. no Tailscale team ID in the embedded binary signature
#   6. checksum/manifest consistency (all slices expose tailscale.h + modulemap,
#      and the exported C symbols we link against are present)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XCFW="${1:-$ROOT/apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework}"

if [ ! -d "$XCFW" ]; then
  echo "FAIL: $XCFW not found — run scripts/build-tailscale.sh first" >&2
  exit 1
fi

FAIL=0
fail() { echo "FAIL: $*"; FAIL=1; }
ok() { echo "OK:   $*"; }

echo "==> validating $XCFW"

# Check 1: three slices present.
for slice in ios-arm64 ios-arm64_x86_64-simulator macos-arm64; do
  if [ -d "$XCFW/$slice" ]; then
    ok "slice present: $slice"
  else
    fail "slice missing: $slice"
  fi
done

# Check 2: no symlinks anywhere in the xcframework.
SYMLINKS="$(find "$XCFW" -type l 2>/dev/null || true)"
if [ -n "$SYMLINKS" ]; then
  fail "symlinks found in xcframework:"
  echo "$SYMLINKS"
else
  ok "no symlinks in xcframework"
fi

# Check 3: PrivacyInfo.xcprivacy present in every slice.
for slice in "$XCFW"/ios-arm64 "$XCFW"/ios-arm64_x86_64-simulator "$XCFW"/macos-arm64; do
  if [ -f "$slice/PrivacyInfo.xcprivacy" ]; then
    ok "PrivacyInfo.xcprivacy present: $(basename "$slice")"
  else
    fail "PrivacyInfo.xcprivacy missing from $(basename "$slice")"
  fi
done

# Check 4: Info.plist at the xcframework root.
if [ -f "$XCFW/Info.plist" ]; then
  ok "Info.plist present at xcframework root"
else
  fail "Info.plist missing from xcframework root"
fi

# Check 5: no Tailscale team ID in the binary signature.
for slice in "$XCFW"/ios-arm64 "$XCFW"/ios-arm64_x86_64-simulator "$XCFW"/macos-arm64; do
  lib="$(find "$slice" -maxdepth 1 -name 'libtailscale*.a' | head -1)"
  if [ -n "$lib" ]; then
    SIGN_INFO="$(codesign -dv "$lib" 2>&1 || true)"
    if echo "$SIGN_INFO" | grep -q 'W5364U7YZB'; then
      fail "$(basename "$slice"): signed with Tailscale team ID W5364U7YZB"
    else
      ok "$(basename "$slice"): no Tailscale team ID in signature"
    fi
  else
    fail "$(basename "$slice"): libtailscale*.a not found"
  fi
done

# Check 6: headers + modulemap in every slice, and required C symbols exported.
for slice in "$XCFW"/ios-arm64 "$XCFW"/ios-arm64_x86_64-simulator "$XCFW"/macos-arm64; do
  name="$(basename "$slice")"
  if [ ! -f "$slice/Headers/tailscale.h" ]; then
    fail "$name: Headers/tailscale.h missing"
    continue
  fi
  if [ ! -f "$slice/Headers/module.modulemap" ]; then
    fail "$name: Headers/module.modulemap missing"
    continue
  fi
  lib="$(find "$slice" -maxdepth 1 -name 'libtailscale*.a' | head -1)"
  # Capture the symbol table once. `nm ... | grep -q` is not usable here: grep
  # exits on the first match, nm gets SIGPIPE, and `set -o pipefail` turns that
  # into a failed pipeline — so a symbol that IS present reads as missing
  # whenever nm's output outgrows the pipe buffer (the macOS slice does).
  SYMS="$(nm -g "$lib" 2>/dev/null || true)"
  missing=""
  for sym in _tailscale_new _tailscale_start _tailscale_close _tailscale_set_dir \
             _tailscale_set_hostname _tailscale_set_authkey _tailscale_set_control_url \
             _tailscale_set_logfd _tailscale_getips _tailscale_dial _tailscale_loopback \
             _tailscale_status_json _tailscale_errmsg _tailscale_listen_packet; do
    # Pure-bash match: no pipeline, so no SIGPIPE and no pipefail surprise.
    # nm lines look like "000000000000002e0 T _tailscale_status_json".
    if [[ $'\n'"$SYMS"$'\n' != *" ${sym}"$'\n'* ]]; then
      missing="$missing $sym"
    fi
  done
  if [ -n "$missing" ]; then
    fail "$name: missing exported symbols:$missing"
  else
    ok "$name: headers, modulemap and required C symbols present"
  fi
done

if [ "$FAIL" -eq 0 ]; then
  echo "==> xcframework validation PASSED"
  exit 0
else
  echo "==> xcframework validation FAILED"
  exit 1
fi
