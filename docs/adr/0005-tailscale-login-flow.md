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
