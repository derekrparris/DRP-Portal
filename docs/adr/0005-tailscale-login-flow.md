# ADR-0005: Tailscale login flow and lifecycle

- Status: Accepted
- Date: 2026-12-26

## Context

The libtailscale C API exposes `tailscale_set_authkey` but no
`startLoginInteractive`. The Swift wrapper (TailscaleKit) has an actor
deadlock around `up()` during interactive login.

## Decision

1. `tailscale_start` (non-blocking) begins the login flow.
2. Poll `tailscale_status_json` (in-memory LocalAPI; survives suspension)
   for `AuthURL` and `BackendState`.
3. Present `AuthURL` in `ASWebAuthenticationSession`; poll until
   `BackendState == "Running"`.
4. Auth keys are supported as an advanced/CI path via `tailscale_set_authkey`.
5. On foreground: probe the loopback listener; if stale, close and recreate
   the node (identity persists in the state dir, so no re-login).

## Consequences

- No Go callbacks cross the FFI boundary; all interaction is polling.
- Login state machine is testable in `drp-tailscale` on macOS.
- Spike item for Phase 3: confirm SOCKS5 UDP datagram round-trip and loopback
  recovery after simulated suspension; record results here.

## Phase 3 implementation notes (2026-12-29)

- **libtailscale pin:** commit `6e39932dde8ba75d13a79281cb0792d78e74e79f`
  (2026-12-08, `tailscale.com v1.106.3`), recorded in
  `vendor/libtailscale.version`. Built by `scripts/build-tailscale.sh` into
  `apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework` with slices
  `ios-arm64`, `ios-arm64_x86_64-simulator` (lipo of arm64 + x86_64) and
  `macos-arm64`; validated by `scripts/validate-tailscale-xcframework.sh`.
- **Status JSON:** `tailscale_status_json` returns the `ipnstate.Status` JSON.
  Observed keys: `Version`, `TUN`, `BackendState`, `AuthURL`, `TailscaleIPs`,
  `Self` (with `HostName`, `DNSName`), `Health`, `MagicDNSSuffix`,
  `CurrentTailnet`, `Peer`, `User`, `ClientVersion`. In `NeedsLogin` the
  `AuthURL` is empty for the first poll(s) and then becomes
  `https://login.tailscale.com/a/…`.
- **Spike: `tailscale_dial("udp", …)`** is stream-framed (socketpair is
  `SOCK_STREAM`, see `newConn` in libtailscale) — not used for media.
- **Spike: SOCKS5 UDP ASSOCIATE** via `tailscale_loopback` preserves
  datagram boundaries: verified end-to-end between two tsnet nodes on a local
  test tailnet (`drp-tailscale/tests/tailnet.rs`:
  `loopback_socks5_udp_associate_preserves_datagrams`), including the
  4-byte-header (`RSV RSV FRAG`) + ATYP address framing.
- **Spike: loopback recovery** — the loopback listener is a 127.0.0.1 TCP
  socket (`tailscale_loopback`), probed with a TCP connect. Closing and
  recreating the node from the same state dir restores `Running` with the
  same tailnet IP (no re-login) and a fresh loopback listener
  (`drp-tailscale/tests/tailnet.rs`:
  `loopback_probe_and_node_restart_keeps_identity`).
- **Testing without a tailnet:** `drp-tailscale-testkit` spawns
  libtailscale's `tstestcontrol` (local control server + DERP + STUN) as a
  child process; the Go runtime of `tstestcontrol` cannot share an address
  space with the Go runtime linked into `drp-tailscale` (duplicate
  `_crosscall2`/`__cgo_panic` symbols, corrupted allocator state).
- **Two Go runtimes in one process:** linking libtailscale's `libtailscale.a`
  and `tstestcontrol`'s archive into the same binary crashes with
  `fatal error: bad sweepgen in refill`; the test control server must be a
  separate process.
