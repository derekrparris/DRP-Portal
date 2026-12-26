# ADR-0002: Embed tsnet via libtailscale for Tailscale connectivity

- Status: Accepted
- Date: 2026-12-26

## Context

Three ways to put an iOS app on a tailnet: require the Tailscale app (App
Review rejects apps that depend on another app being installed), ship a
`NEPacketTunnelProvider` VPN extension (entitlement, user prompt, conflicts
with the user's VPN), or link tsnet in-process.

## Decision

Link `libtailscale` (Go `c-archive` of tsnet) into the app. The app becomes
its own tailnet device; only its own connections go over the tailnet. No
NetworkExtension entitlement, no VPN profile prompt.

## Consequences

- Build pipeline must produce a `Tailscale.xcframework` (ios-arm64,
  ios-arm64-simulator, macos-arm64) with a privacy manifest and no symlinks.
- `tailscale_dial` returns a `SOCK_STREAM` socketpair: TCP only. UDP media
  goes through the loopback SOCKS5 proxy's UDP ASSOCIATE instead.
- Never call `tailscale_up` (blocks for the whole login flow). Use
  `tailscale_start` + `tailscale_status_json` polling for the login URL.
- The loopback TCP listener can be reclaimed on iOS suspension; probe and
  restart the node on foreground (identity persists in the state dir).
- ~30–50 MB Go runtime overhead; node starts lazily.
