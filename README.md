# DRP Portal

Control your Mac from your iPhone or iPad — a native, open-source (Apache-2.0)
remote desktop client for macOS Screen Sharing, with Tailscale built in.

## Status

**Phase 6 — Polish & release.** The Rust core
speaks RFB 3.3/3.7/3.8 and Apple `RFB 003.889` with VNC-DES, Apple DH (type 30)
and Apple RSA-SRP (type 33) authentication, activates the AES-128-CBC record
layer from the `0x44f` rekey, decodes standard and Apple encodings
(`0x3e8`/`0x3e9`/`0x3ea`, `0x450` cursor, `0x451` layout, clipboard, metadata)
into a dirty-tile framebuffer, and is exposed to Swift through UniFFI. Tailscale
runs embedded through libtailscale (tsnet): `drp-tailscale` wraps the C API and
the loopback SOCKS5 proxy (including UDP ASSOCIATE), and the app has a Tailscale
sign-in sheet. The SwiftUI app has a host library (SwiftData + Keychain),
add-host flow, a Metal framebuffer + cursor renderer, and touch input
(tap/double-tap/drag/two-finger scroll/right-click). Adaptive media adds the
`0x1c` MediaStreamOptions offer, RFC 3711 SRTP (AES-256-CM + HMAC-SHA1-80),
HEVC over RTP (Apple's DONL variant) and AAC-ELD depacketization, a UDP media
session (direct or through tsnet's SOCKS5 UDP ASSOCIATE), and Swift
VideoToolbox/AudioToolbox decoders. Standard 003.889 sessions arm Apple's
`0x09` push updates (other RFB servers get incremental `0x03` polling), the
renderer drains the first update even if it arrives before the Metal view
exists, and High Performance falls back to its TCP framebuffer when HEVC
video does not decode. Phase 6 adds hardware-keyboard input
(USB-HID → X11 keysym table, `pressesBegan`/`UIKeyCommand` capture, sticky
modifier bar), an on-screen software keyboard that pops up when tapping the
remote screen and toggles from the session toolbar, a hold-to-cycle `⌘⇥` app
switcher in the session toolbar, background teardown with foreground reconnect,
pinch-to-zoom and two-finger pan of the remote screen (with pointer and cursor
mapped through the same viewport), Apple `0x17` gesture events (rotate → Rotate,
three-finger tap → Look Up), and the app's privacy manifest. Precise scrolling
uses Apple's `0x17` kind 11 scroll-wheel events on Macs (phased continuous
point deltas for touch/trackpad, line-based notches for mouse wheels, RFB wheel
buttons on non-Apple servers). Hardware mouse and trackpad input supports hover,
left/right/middle click and drag (without raising the software keyboard),
Control-click for right-click, wheel and two-finger scrolling, and optional
pointer lock (`prefersPointerLocked` + `GCMouse` relative motion) so mousing to
the bottom edge reaches the Mac's hidden Dock — Escape or the toolbar mouse
button releases back to the iPad pointer (and the iPad's Dock). See
[`docs/plan.md`](docs/plan.md).

## What it will do

- View and control a Mac from iPhone or iPad (pointer, keyboard, trackpad
  gestures, clipboard, multi-display, dynamic resolution).
- Speak both standard RFB (VNC compatibility mode) and Apple's Screen Sharing
  **High Performance** mode (HEVC video + audio over SRTP/UDP).
- Reach your Mac from anywhere through an **embedded Tailscale node** — no
  VPN profile, no NetworkExtension, no account of ours.

## Repository layout

| Path | What |
|---|---|
| `docs/plan.md` | The implementation plan |
| `docs/adr/` | Architecture decision records |
| `docs/provenance.md` | Third-party references consulted (clean-room log) |
| `rust/` | `drp-protocol`, `drp-session`, `drp-tailscale`, `drp-ffi`, `drp-cli` |
| `apple/` | SwiftUI app (`DRPPortal.xcodeproj`, checked in), local SwiftPM packages |
| `scripts/` | Build and validation scripts |
| `vendor/` | Pinned third-party sources (libtailscale) |

## Development

```sh
# Rust
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
bash scripts/build-tailscale.sh            # libtailscale → Tailscale.xcframework
bash scripts/build-tailscale-testcontrol.sh  # local test control server for tailnet tests
cargo test --workspace --manifest-path rust/Cargo.toml
cargo clippy --workspace --all-targets --manifest-path rust/Cargo.toml -- -D warnings
cargo deny check --manifest-path rust/Cargo.toml

# Headless harness
cargo run -p drp-cli -- probe 192.168.1.20 --user derek --password '…'
cargo run -p drp-cli -- capture 192.168.1.20 --user derek --password '…' --frames 30 --out frame.ppm
# High Performance mode (Apple 003.889 record layer) and/or Tailscale transport
cargo run -p drp-cli -- probe 192.168.1.20 --user derek --password '…' --high-performance
cargo run -p drp-cli -- probe 100.64.0.1 --user derek --password '…' --tailscale --ts-state ./tailscale-state

# Apple
# apple/DRPPortal.xcodeproj is checked in and is the source of truth for
# targets, files, signing and version settings. New Swift files are picked up
# from the synchronized folders (DRPPortal/, DRPPortalTests/).
cd apple
xcodebuild -project DRPPortal.xcodeproj -scheme DRPPortal \
  -destination 'generic/platform=iOS Simulator' build CODE_SIGNING_ALLOWED=NO
```

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
