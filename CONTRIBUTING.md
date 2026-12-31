# Contributing to DRP Portal

Thanks for your interest. DRP Portal is Apache-2.0 licensed and aims to stay
that way: every contribution must be compatible with that license.

## Ground rules

1. **Clean room.** Do not copy code, comments, or prose from GPL, AGPL, or
   source-available non-commercial projects (for example OpenScreens, iVNC,
   iShareScreen). You may read public protocol documentation and cite it by
   link in `docs/provenance.md`. If you consult a third-party reference, log
   it there.
2. **SPDX headers.** Every source file starts with:
   `// SPDX-License-Identifier: Apache-2.0`
3. **Tests first.** Protocol code lands with unit tests and, where relevant,
   golden byte fixtures.
4. **No secrets.** Never commit credentials, auth keys, provisioning profiles,
   or captured traffic that contains real hostnames or passwords.

## Development setup

```sh
# Rust
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo test --workspace --manifest-path rust/Cargo.toml

# Apple
# apple/DRPPortal.xcodeproj is checked in and is the source of truth for
# targets, files, signing and version settings. New Swift files are picked up
# from the synchronized folders (DRPPortal/, DRPPortalTests/).
cd apple
xcodebuild -project DRPPortal.xcodeproj -scheme DRPPortal \
  -destination 'generic/platform=iOS Simulator' build
```

## Commit messages

Use imperative mood, a short subject line, and a body explaining the *why*.
Reference the phase from `docs/plan.md` when relevant (e.g. `Phase 1:`).

## Pull requests

- `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` must pass.
- `cargo deny check` must pass (license allowlist in `rust/deny.toml`).
- Keep changes scoped; one concern per PR.
