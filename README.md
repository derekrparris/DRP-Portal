# DRP Portal

Control your Mac from your iPhone or iPad — a native, open-source (Apache-2.0)
remote desktop client for macOS Screen Sharing, with Tailscale built in.

## Status

**Phase 2 — iOS app MVP (in progress).** The Rust core speaks RFB 3.3/3.7/3.8
with VNC-DES, Apple DH (type 30) and Apple RSA-SRP (type 33) authentication,
decodes Raw/CopyRect/Hextile/ZRLE/zlib frames into a dirty-tile framebuffer,
and is exposed to Swift through UniFFI. The SwiftUI app has a host library
(SwiftData + Keychain), add-host flow, a Metal framebuffer renderer, and
touch input (tap/drag/two-finger scroll/right-click). Tailscale, Apple High
Performance mode and media streaming land in later phases. See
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
| `apple/` | SwiftUI app (XcodeGen `project.yml`), local SwiftPM packages |
| `scripts/` | Build and validation scripts |
| `vendor/` | Pinned third-party sources (libtailscale) |

## Development

```sh
# Rust
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo test --workspace --manifest-path rust/Cargo.toml
cargo clippy --workspace --all-targets --manifest-path rust/Cargo.toml -- -D warnings
cargo deny check --manifest-path rust/Cargo.toml

# Headless harness (Phase 1)
cargo run -p drp-cli -- probe 192.168.1.20 --user derek --password '…'
cargo run -p drp-cli -- capture 192.168.1.20 --user derek --password '…' --frames 30 --out frame.ppm

# Apple
brew install xcodegen
cd apple && xcodegen generate
xcodebuild -project DRPPortal.xcodeproj -scheme DRPPortal \
  -destination 'generic/platform=iOS Simulator' build CODE_SIGNING_ALLOWED=NO
```

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
