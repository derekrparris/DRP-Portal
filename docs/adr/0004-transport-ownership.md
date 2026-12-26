# ADR-0004: Transport ownership lives in Rust

- Status: Accepted
- Date: 2026-12-26

## Context

The transport could be owned by Swift (`NWConnection`/`URLSession`) or by
Rust. The CLI harness needs the same transports as the app, and the tailnet
node is a Rust-side C library.

## Decision

The `Transport` trait lives in `drp-session`. Implementations: `Tcp`
(tokio), `TailscaleTcp` (`tailscale_dial` fd → `UnixStream`), and
`Socks5Udp` (RFC 1928 UDP ASSOCIATE via `tailscale_loopback`, media only).

## Consequences

- The CLI can exercise every transport headlessly on macOS.
- Swift never touches sockets; it only calls `PortalSession` methods.
- Degradation ladder is implemented once, in Rust.
