# DRP Portal — Implementation Plan (Rev. 2)

> Status: **Approved** · License: Apache-2.0 · Targets: iPhone + iPad (iOS 18+), macOS CLI harness

## 1. Purpose & Scope

**What:** A native iPhone/iPad app (SwiftUI + Metal) that views and controls a Mac's screen, matching macOS Screen Sharing capabilities (view, pointer/keyboard control, clipboard, multi-display, dynamic resolution, and — in High Performance mode — HEVC video + audio), with Tailscale as the remote transport and no account or relay server of our own.

**Non-goals (v1):** iOS/iPadOS as host; Windows/Linux targets; file transfer; ARD admin features; any code copied from GPL/AGPL/PolyForm prior art.

**Constraints:** Apache-2.0; hand-rolled Swift and Rust; Tailscale for remote reach; iPhone + iPad from one codebase.

**Revision note:** Tailscale integration decision made — **embed tsnet via libtailscale**. Sections 3.3, 4.2, 4.3, 4.6, 7 (Phase 3), 10 and Critical Files reflect this.

## 2. Current State

Repo contains `LICENSE` (Apache-2.0) and a 3-line `README.md`. Greenfield.

## 3. Findings That Shape the Design

### 3.1 Two protocol paths to a Mac

| | **Standard RFB** (compat mode) | **Apple High Performance** |
|---|---|---|
| Trigger | "VNC viewers may control screen with password" enabled | Client speaks `RFB 003.889` + Apple auth |
| Auth | None(1), VNC-DES(2), Apple DH(30), RSA1/SRP(33), Kerberos(35), Direct SRP(36) | Same Apple types (30/33/35/36) |
| Transport | Plain TCP | TCP 5900 control + **AES-128-CBC record layer** after rekey (`0x44f`); optional **HEVC RExt 4:4:4 over SRTP/UDP** (UDP 5900 audio/RTCP, 5901 video) |
| Encodings | Raw, CopyRect, Hextile, ZRLE, zlib(`0x06`) | Apple codecs `0x3e8`/`0x3e9`/`0x3ea`, `0x3f3` (MVS, deferred), cursor `0x450`, layout `0x451`, clipboard `0x1f`/`0x0b`, heartbeat `0x14` |
| Role in plan | **Phase 1–2 MVP**, universal fallback | **Phase 4–5**, the Mac-to-Mac-equivalent experience |

Both share the RFB handshake; one Rust protocol core serves both.

### 3.2 Prior art and license boundaries

| Project | License | Usable? |
|---|---|---|
| OpenScreens | GPL-3.0 | **No** — clean-room only |
| iShareScreen + `docs/apple_vnc_rfc.md` | AGPL-3.0 | **Reference only** — cite by link, never copy prose/code |
| iVNC | PolyForm Noncommercial | **No** |
| neatvnc | ISC | Yes — CI test peer (implements Apple DH) |
| tunnelless | MIT | Yes — build-pipeline lessons + attribution in `NOTICE` |
| tailscale/libtailscale | BSD-3-Clause | Yes — embedded node, attribution in `NOTICE` |

Keep `docs/provenance.md` logging every third-party reference consulted.

### 3.3 Tailscale on iOS — **Decision: embed tsnet via libtailscale**

The app links `libtailscale` (Go `c-archive` of tsnet) and becomes its own tailnet device. No `NEPacketTunnelProvider`, no NetworkExtension entitlement, no "Allow VPN configuration" prompt, no conflict with the user's VPN. The Mac just runs the normal Tailscale app. Verified against libtailscale `main` source:

**C API surface** (`tailscale.h`): `tailscale_new`, `tailscale_start`, `tailscale_up`, `tailscale_close`, `tailscale_set_dir`, `tailscale_set_hostname`, `tailscale_set_authkey`, `tailscale_set_control_url`, `tailscale_set_ephemeral`, `tailscale_set_logfd`, `tailscale_getips`, `tailscale_dial`, `tailscale_listen`, `tailscale_accept`, `tailscale_getremoteaddr`, `tailscale_loopback`, `tailscale_status_json`, `tailscale_errmsg`. Handle is a plain `int`.

**Transport facts (from `tailscale.go` / `net/socks5/socks5.go`):**
- `tailscale_dial(sd, "tcp", "host:5900")` → fd backed by an `AF_LOCAL/SOCK_STREAM` socketpair bridged by two `io.CopyBuffer` goroutines. **TCP works; UDP datagram boundaries are lost** (stream pipe) — never use `tailscale_dial` for UDP.
- `tailscale_loopback(sd, …)` → loopback TCP listener running a **SOCKS5 proxy** (auth: user `tsnet`, password = 32-byte `proxyCred`) plus LocalAPI over HTTP basic auth. The SOCKS5 server implements **UDP ASSOCIATE** (`handleUDP`: binds a local UDP socket, forwards datagrams per target via tsnet's UDP dialer, 8 KiB buffer). **This is the media-path UDP route.**
- `tailscale_status_json(sd, &json)` → `ipnstate.Status` JSON via tsnet's **in-memory** LocalAPI listener — explicitly documented to survive iOS suspension where the loopback TCP listener goes stale. Carries `BackendState`, `AuthURL`, `TailscaleIPs`, peers.
- **Interactive login:** the C API has no `startLoginInteractive`. `tailscale_start` (non-blocking) begins the login flow; poll `tailscale_status_json` for `AuthURL`, present it in `ASWebAuthenticationSession`/`SFSafariViewController`, then poll until `BackendState == "Running"`. `tailscale_set_authkey` is the alternative for automation/CI.
- **Avoid `tailscale_up`** — it blocks until usable (minutes for interactive login; tunnelless documents the actor-deadlock this causes). Use `start` + status polling only.
- **iOS suspension hazard:** the OS can reclaim the loopback TCP listener while suspended, leaving the loopback address permanently stale (upstream comment). Mitigation: on foreground, probe the loopback with a TCP connect; if dead, `tailscale_close` + `tailscale_new` + `start` (node identity persists in `dir`, so no re-login). The TCP control channel via `tailscale_dial` does not depend on the loopback listener.
- **State:** `tailscale_set_dir` → Application Support subdir persists node identity across launches. `tailscale_set_hostname("drp-portal-<device>")` names the node in the admin console. `tailscale_set_control_url` optionally supports Headscale/self-hosted control.
- **Logging:** `tailscale_set_logfd` → pipe into an `os_log` ring buffer for diagnostics (or `-1` to discard).

**Build:** `go build -buildmode=c-archive` per slice (`GOOS=ios GOARCH=arm64` device, `ios/arm64` simulator, `macos/arm64` for the CLI) → `libtailscale.a` + `tailscale.h` → package as `Tailscale.xcframework`. Inject `PrivacyInfo.xcprivacy` (ITMS-91053), no symlinks, unsigned (app signs on embed) — the six upload-time checks tunnelless documents. Pin libtailscale to a specific commit; verify `tailscale_status_json` exists at that commit (fall back to LocalAPI-over-loopback if not).

**App Review:** tunnelless proves the model on a physical device with an empty entitlements file; include review notes explaining the embedded userspace node. `NSLocalNetworkUsageDescription` + `NSBonjourServices` (`_rfb._tcp`) cover Bonjour discovery and tsnet's direct LAN UDP.

### 3.4 Rust vs Swift split

| Rust (`drp-*` crates) | Swift (app) |
|---|---|
| RFB wire codec, handshake, all auth branches, record layer, encodings, framebuffer model, SRTP, HEVC NAL/AAC framing, transports (TCP, libtailscale dial, SOCKS5 UDP), session state machine, Tailscale node lifecycle | SwiftUI shell, Metal renderer, VideoToolbox HEVC decode, AudioToolbox AAC-ELD decode, Keychain, Bonjour, gestures/keyboard, Tailscale login UI, SwiftData host store |

## 4. Architecture

### 4.1 Components

```
┌──────────────────────────── DRP Portal.app (SwiftUI, iOS 18+) ───────────────────────────┐
│ HostsView ─ ConnectSheet ─ SessionView(Metal) ─ SettingsView ─ TailscaleSheet            │
│   │            │              │                                                           │
│ HostStore   Keychain      InputRouter (touch/trackpad/keyboard)   ClipboardBridge         │
│ (SwiftData)                   │                                                           │
│                          DRPRenderer (Metal: tile uploads, cursor texture, CADisplayLink) │
│                          MediaPipeline (VideoToolbox HEVC, AudioToolbox AAC-ELD)          │
│                               │  UniFFI                                                   │
├───────────────────────────────┼───────────────────────────────────────────────────────────┤
│ drp-ffi  (PortalSession, TailscaleManager, SessionListener, records)                      │
│ drp-session (state machine, tokio runtime, Transport trait)                               │
│   ├─ TcpTransport (direct)                                                                │
│   ├─ TailscaleTcpTransport  (tailscale_dial fd → UnixStream)                              │
│   └─ Socks5UdpTransport     (hand-rolled RFC 1928 UDP ASSOCIATE via tailscale_loopback)   │
│ drp-protocol (wire, handshake, auth, record layer, messages, encodings, framebuffer, srtp)│
│ drp-tailscale (extern "C" bindings to libtailscale; node lifecycle; status; login URL)    │
└───────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 Rust workspace (`rust/`)

- **`drp-protocol`** (pure, no I/O):
  - `wire`: big-endian reader/writer with bounded reads.
  - `handshake`: version negotiation (3.3 / 3.7 / 3.8 / 3.889), security-type list parsing.
  - `auth`: `None`, `VncAuth` (DES challenge-response), `AppleDH` (type 30: fixed 1024-bit group, `MD5(shared)` → AES key, 64+64-byte credential blob; **resolve CBC-zero-IV vs ECB discrepancy against a real Mac**), `AppleSRP` (type 33 RSA1 envelope + SRP-6a RFC 5054 4096-bit / SHA-512 / PBKDF2; type 36 direct SRP; wrap key `SHA-256(K)[0..16]`), `Kerberos` (type 35 — parse and skip).
  - `record_layer`: `u16 len || ciphertext`, plaintext `u16 body_len || body || filler || SHA-1(20)`, persistent AES-128-CBC context per direction, sequence counters, rekey `0x44f` (ECB-unwrap under wrap key, rotate key+IV).
  - `messages`: standard RFB + Apple `0x21`, `0x12`, `0x0a`, `0x1d`, `0x08`, `0x09`, `0x10`, `0x15`, `0x1a`, `0x1c`, `0x14`, `0x1f`, `0x0b`.
  - `encodings`: Raw, CopyRect, Hextile, ZRLE (persistent zlib stream), zlib `0x06`, Apple `0x3e8`/`0x3e9`/`0x3ea`; pseudo: DesktopSize, Cursor `-239`, Apple cursor `0x450`, layout `0x451`, keyboard source `0x455`, media announce `0x3f2`. `0x3f3` MVS deferred.
  - `framebuffer`: BGRA8888 target, 64×64 dirty-tile tracking.
  - `srtp`: AES-CM + HMAC-SHA1-80, RFC 3711 test vectors.
  - `media`: HEVC NAL extraction (Annex B → length-prefixed), AAC-ELD frame extraction, minimal RTCP.
- **`drp-session`**: `Session` state machine (`Idle → Resolving → Connecting → Authenticating → Negotiating → Streaming → Reconnecting → Closed`), `Transport` trait, tokio runtime, event emission, reconnect with backoff, keepalive.
- **`drp-tailscale`**: safe wrapper over libtailscale:
  - `Node::new(dir, hostname, control_url?)` → `start()` (non-blocking), `status() -> Status { backend_state, auth_url, ips, peers }` (parses `tailscale_status_json`), `wait_running(timeout)`, `dial_tcp(host, port) -> tokio::net::UnixStream` (from the socketpair fd), `loopback() -> (SocketAddr, String /*proxyCred*/)`, `probe_loopback()`, `restart()`, `close()`, `set_authkey()`, `set_logfd()`.
  - `Socks5UdpTransport`: hand-rolled RFC 1928 client — TCP connect to loopback, username/password auth (`tsnet`/proxyCred), `UDP ASSOCIATE`, then datagram send/recv with the 10-byte SOCKS5 UDP header. Used only for the SRTP media path; one association can address both UDP 5900 and 5901 (server keys target conns by destination).
  - No Go callbacks are registered; all interaction is polling — avoids cross-thread callback hazards.
- **`drp-ffi`**: UniFFI surface (below).
- **`drp-cli`**: `probe`, `capture`, `record`, `bench`; on macOS links the macOS slice of libtailscale so the tailnet path is testable headlessly (`drp-cli --tailscale <host>`).

Key crates: `tokio`, `aes`/`cbc`/`ecb`, `sha1`, `sha2`, `md-5`, `pbkdf2`, `hmac`, `num-bigint`, `flate2`, `rand`. DES hand-rolled with NIST vectors. `cargo-deny` allowlist: Apache-2.0, MIT, BSD-2/3, ISC, MPL-2.0 (UniFFI), Unicode-3.0.

### 4.3 FFI surface (UniFFI → Swift)

```swift
// Records
ConnectOptions { host, port, username, password, authPreference, qualityPreset, transport }
TransportConfig { .direct | .tailscale }          // tailnet node is app-global, not per-host
TileUpdate { width, height, tiles: [Tile { x, y, w, h, bgra: Data }] }
CursorUpdate { hotspot, image or systemCursor }
DisplayLayout { displays: [Display { id, name, bounds, scale, isMain }], current }

// Objects
PortalSession {
  connect(options), disconnect()
  pointer(x, y, buttons), scroll(dx, dy), key(keysym, down), keyChord(modifiers, keysym)
  setClipboard(text), requestRefresh(), setQuality(preset), selectDisplay(id), resize(w, h)
  setListener(listener)
}
TailscaleManager {
  start(hostname, stateDir, controlURL?)   // non-blocking; node persists in stateDir
  status() -> TailscaleStatus { state, authURL?, ips, hostname }
  waitRunning(timeoutMs) -> TailscaleStatus
  signOut()                                 // close + wipe state dir
  setAuthKey(key)                           // advanced/CI path
  onForeground()                            // probe loopback; restart node if stale
}
SessionListener { onState, onTiles, onCursor, onClipboard, onLayout, onMediaConfig, onError }
```

Frame path: **tile deltas only**; if profiling shows UniFFI copy overhead, add a small C shim exposing a shared buffer pointer for the hot path. Media path: Rust hands raw HEVC access units + timestamps to Swift; VideoToolbox decodes straight into a `CVPixelBuffer` → Metal texture.

### 4.4 Swift app (`apple/`)

- **Targets:** one app target, iPhone + iPad (universal), iOS 18.0+, Swift 6 strict concurrency, Observation.
- **Modules (local SwiftPM packages):** `DRPFFI` (binary target + generated bindings), `DRPRenderer`, `DRPMedia`, `DRPUI`.
- **Renderer:** `MTKView`/`CAMetalLayer`, one framebuffer texture (region uploads per dirty tile), separate cursor texture, `CADisplayLink` up to 120 Hz, aspect-fit + pan/zoom, external display scene support.
- **Input:** direct touch (tap=click, drag=drag, two-finger tap=right-click, two-finger drag=scroll, pinch=view zoom, long-press-drag=click-drag); trackpad mode (relative pointer, rotate/Look Up as Apple gesture events, Phase 6); hardware keyboard (`pressesBegan/Ended` + `UIKeyCommand` with `wantsPriorityOverSystemBehavior` for ⌘Q/⌘Space/⌘Tab, USB-HID → X11 keysym table, sticky modifier bar); on-screen keyboard (`UIKeyInput` responder, tap to show, toolbar toggle, Hide Keyboard accessory, Settings toggle); app switcher (`⌘⇥` toolbar control: tap sends Command+Tab, hold repeats Tab, lift releases Command); `UIPointerInteraction` for iPad mouse/trackpad.
- **Clipboard:** `UIPasteboard` ↔ Apple pasteboard archive (`0x1f`/`0x0b`) in High Performance mode; `ClientCutText` in standard RFB; explicit user action only.
- **Host store:** SwiftData `Host`; secrets in Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), optional Face ID gate.
- **Tailscale UI:** `TailscaleSheet` — sign-in (opens `authURL` from `TailscaleManager.status()` in `ASWebAuthenticationSession`), node status pill (state, tailnet IP), sign-out; advanced: auth key, custom control URL.

### 4.5 Data model

```
Host { id: UUID, name, address (hostname | tailnet name | IP), port = 5900,
       username, authPreference (.auto | .account | .vncPassword),
       quality (.highPerformance | .balanced | .lowBandwidth),
       preferredDisplayID?, lastConnectedAt, createdAt }
```
Auth auto-negotiation order from advertised types: **36 → 33 → 30 → 2 → 1**. Surface the negotiated method in the session UI.

### 4.6 Transport & Tailscale

- `Transport` trait in Rust: `connect(addr) -> (read, write)`; impls:
  - `Tcp` — direct `tokio::net::TcpStream` (LAN / when the user's VPN already routes the tailnet).
  - `TailscaleTcp` — `tailscale_dial(sd, "tcp", "host:5900")` → `OwnedFd` → `tokio::net::UnixStream::from_std` (socketpair is `SOCK_STREAM`; MagicDNS names resolve inside tsnet).
  - `Socks5Udp` — media only, via `tailscale_loopback` + RFC 1928 UDP ASSOCIATE.
- **Degradation ladder:** High Performance + UDP media (SOCKS5 UDP) → High Performance TCP framebuffer (`tailscale_dial`) → standard RFB → error with hint.
- **Lifecycle:** node started lazily on first tailnet connect; state persisted in Application Support; on foreground `TailscaleManager.onForeground()` probes the loopback and restarts the node if stale; sessions tear down on backgrounding (iOS suspends the process) with state restoration and fast reconnect.
- **Login flow (user-facing):** TailscaleSheet shows "Sign in to Tailscale" → tap → `status()` returns `authURL` → `ASWebAuthenticationSession` opens it → sheet polls `waitRunning` → shows node name + tailnet IP → done. Failure states: no network, login cancelled/timed out (show retry), node key expired (re-open auth URL).

### 4.7 Security model

- Transport confidentiality from Tailscale (WireGuard). Protocol crypto (MD5+AES type 30, AES-CBC+SHA-1 record layer) is legacy defense-in-depth — document in `SECURITY.md`.
- Prefer SRP (33/36); warn when only VNC-DES (2) or None (1) is available.
- Passwords memory-only in Rust, Keychain in Swift, never logged; diagnostics redact host/username/password; Tailscale node state dir excluded from backups (`isExcludedFromBackup`).
- Export compliance: standard crypto only → `ITSAppUsesNonExemptEncryption` self-classification.

## 5. User-Facing Flows and States

1. **First launch (empty state):** onboarding card — "Turn on Screen Sharing on your Mac", Tailscale sign-in prompt, "Add your first Mac".
2. **Hosts:** list (name, address, last connected); "+" → Add Host sheet: Bonjour `_rfb._tcp` discovery or manual host/tailnet name, port, username, password, auth mode (Auto), quality preset; "Test connection" runs `probe`.
3. **Connect:** `Resolving → Connecting → Authenticating → Negotiating → Streaming`; failures map to hints: wrong password, unreachable/timeout (8 s), Mac asleep, Tailscale not signed in, no supported auth type, protocol mismatch.
4. **Session:** full-bleed remote screen; floating toolbar (modifiers, clipboard, display picker, quality, disconnect); quality pill; auto-reconnect with countdown; idle timer disabled; clean teardown on backgrounding.
5. **Settings:** Tailscale node, input mode, scroll direction, biometric lock, diagnostics export (redacted), licenses/attribution.

## 6. Repository Layout

```
DRP-Portal/
├── LICENSE  NOTICE  README.md  CONTRIBUTING.md  SECURITY.md
├── docs/ architecture.md  provenance.md  protocol/  adr/0001..0005
├── rust/ Cargo.toml (workspace)
│   ├── drp-protocol/  drp-session/  drp-tailscale/  drp-ffi/  drp-cli/
│   └── deny.toml
├── apple/ DRPPortal.xcodeproj (checked in, synchronized folders)  DRPPortal/  Packages/{DRPFFI,DRPRenderer,DRPMedia,DRPUI}/
├── vendor/ libtailscale/ (pinned commit, submodule or checksummed tarball)
├── scripts/ build-rust-xcframework.sh  build-tailscale.sh  validate-tailscale-xcframework.sh  gen-bindings.sh
└── .github/workflows/ ci.yml  release.yml
```

## 7. Phased Implementation Plan

### Phase 0 — Foundation
- `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/provenance.md`, ADRs (Rust core + UniFFI; **embedded tsnet via libtailscale**; clean-room policy; transport ownership; Tailscale login flow), SPDX headers, `.editorconfig`, `.gitignore`.
- Rust workspace skeleton, `cargo-deny`, Xcode project `apple/DRPPortal.xcodeproj`, CI (macOS runner: `cargo test/clippy/fmt`, `xcodebuild build` for simulator, `swiftlint`).
- **Exit:** CI green; placeholder app builds and launches on simulator.

### Phase 1 — RFB core + CLI harness (Rust)
- `drp-protocol`: wire, handshake 3.3/3.7/3.8, auth None/DES/30/33/36, ClientInit/ServerInit, SetPixelFormat, SetEncodings, FBUR, Raw/CopyRect/Hextile/ZRLE/zlib `0x06`, cursor pseudo-encodings, key/pointer, ClientCutText.
- `drp-session` + `drp-cli` (`probe`, `capture`, `record`, `bench`).
- Tests: crypto vectors (RFC 5054 SRP, NIST DES, AES-CBC), ZRLE tile vectors, golden byte streams; integration against neatvnc (Docker) for RFB 3.8 + Apple DH; manual against a real Mac (VNC-password and account modes).
- **Exit:** CLI authenticates to a real Mac with account credentials (33/36/30) and VNC password, renders correct frames, moves the Mac's cursor.

### Phase 2 — iOS app MVP (standard RFB)
- SwiftUI shell, host library (SwiftData), connect flow, Keychain, Bonjour discovery, Metal renderer with tile uploads, touch/pointer/keyboard input, clipboard, reconnect, diagnostics.
- **Exit:** TestFlight build controls a Mac over LAN (VNC-compat and account auth); 30+ fps on a 1440p display over Wi-Fi.

### Phase 3 — Tailscale embedded (libtailscale)
1. **Build pipeline:** `scripts/build-tailscale.sh` — pin libtailscale commit; `go build -buildmode=c-archive` for `ios/arm64`, `ios/arm64-simulator`, `macos/arm64`; package `Tailscale.xcframework`; inject `PrivacyInfo.xcprivacy`; no symlinks; unsigned. `validate-tailscale-xcframework.sh` runs the six upload-time checks (slices, privacy manifest, team ID, symlinks, version floors, checksum) in CI on every release build.
2. **`drp-tailscale` bindings:** `extern "C"` declarations from `tailscale.h`; safe `Node` wrapper (start, status JSON parse, wait_running, dial_tcp → `UnixStream`, loopback, probe, restart, close, set_dir/hostname/authkey/control_url/logfd). Unit tests on macOS slice.
3. **Login flow:** `TailscaleManager` UniFFI object + `TailscaleSheet` (authURL → `ASWebAuthenticationSession` → poll `waitRunning`); auth-key path for CI; custom control URL (Headscale) as advanced setting.
4. **TCP transport:** `TailscaleTcp` via `tailscale_dial`; `drp-cli --tailscale <host>` exercises it headlessly on macOS.
5. **UDP transport:** `Socks5UdpTransport` (RFC 1928 auth + UDP ASSOCIATE + datagram framing) against `tailscale_loopback`; loopback-staleness probe + node restart on foreground; test against a local UDP echo peer on the tailnet.
6. **Spike outcome recorded in ADR-0005:** confirm `tailscale_dial("udp", …)` is stream-framed (expected) and SOCKS5 UDP preserves datagrams; confirm loopback recovery after simulated suspension.
- **Exit:** app connects to a Mac by tailnet name with the Tailscale app *not installed* on the iPhone; no VPN profile prompt; TCP session works over tailnet; SOCKS5 UDP datagram round-trip verified; node survives relaunch without re-login.

### Phase 4 — Apple High Performance mode (framebuffer path)
- `RFB 003.889`, type 33/36 auth, cleartext prelude (ViewerInfo → SetEncryption(1) → SetEncryption(2)), rekey `0x44f`, AES-128-CBC record layer, encrypted preface (SetDisplayConfiguration `0x1d`, SetEncodings), `0x451` layout handling (incl. cursor re-arm with `0x09` + non-incremental FBUR), Apple codecs `0x3e8`/`0x3e9`/`0x3ea`, cursor `0x450`, clipboard `0x1f`/`0x0b`, heartbeat `0x14`, `0x10` EncryptedInputEvent, `0x455`/`0x1a` keyboard source, dynamic resolution.
- **Exit:** High Performance session to a Mac at 30+ fps on LAN; mid-session resize works; clipboard round-trips.

### Phase 5 — Adaptive media (HEVC/SRTP/UDP) + audio
- `0x1c` MediaStreamOptions negotiation, SRTP (RFC 3711 vectors), HEVC RExt 4:4:4 → VideoToolbox → Metal, AAC-ELD → AudioToolbox, RTCP, jitter buffer, keyframe recovery; UDP via `Socks5UdpTransport` over the tailnet (or documented degradation to TCP framebuffer).
- **Exit:** 60 fps HEVC video + audio on LAN and over Tailscale; clean fallback when UDP is blocked.

### Phase 6 — Polish & release
- Trackpad mode (relative pointer, rotate/Look Up as Apple gesture events), hardware-keyboard remap, external display, accessibility, localization, App Store assets, privacy manifest, export compliance, TestFlight, open-source release.
- Stretch: `0x3f3` MVS codec.

**Done (2026-12-30):** hardware keyboard — USB-HID → X11 keysym table
(`Keysym.swift`, checked against the SDK's `UIKeyConstants.h` and
`keysymdef.h`), `pressesBegan`/`pressesEnded` capture as first responder,
`UIKeyCommand` + `wantsPriorityOverSystemBehavior` for the system-reserved
chords, sticky modifier bar (⌃/⌥/⌘/⇧ latch until the next key), idle timer
disabled during a session, background teardown + foreground reconnect, app
`PrivacyInfo.xcprivacy`, and a `DRPPortalTests` unit-test target wired into CI.
Also: Settings screen (natural scrolling, Tailscale node, diagnostics,
licenses/attribution), "Test connection" probe (`drp-ffi::probe` + Add Host
sheet), 1024×1024 opaque app icon, accessibility labels on the session
toolbar, and CI fixes (validator SIGPIPE, cargo-deny on macOS, Swift 6
concurrency errors on the CI Xcode).
**Done (2026-12-31):** trackpad/touch gestures and view zoom — Apple `0x17`
GestureEvent builders for Magnify (kind 3, pinch), Rotate (kind 5, counter-clockwise
degrees) and Look Up (kind 7) in `drp-protocol::apple`; session methods gated
on the Mac's `0x17` capability (`Session::supports_gesture_events`);
`SessionInfoFfi.supports_gestures` plus FFI commands; `GestureMapping` and
`RemoteInputView` rotate / three-finger-tap recognizers (pinch and rotate
recognize simultaneously); local `Viewport` zoom (pinch 1×–12× anchored at the
pinch point, clamped so the framebuffer covers the view, two-finger pan while
zoomed, pointer/cursor/renderer all mapped through the viewport, toolbar zoom
percentage with tap-to-fit); Settings footer documenting the gestures. Also:
on-screen software keyboard — `SoftwareKeyboardInputView` as a `UIKeyInput`
responder shows the system keyboard; tapping the remote screen shows it
(unless the Settings "Show keyboard on tap" toggle is off), the session toolbar
keyboard button toggles it, its input accessory hides it, sticky modifiers
apply to typed characters, and the toolbar stays above the keyboard. Also:
app switcher toolbar control `⌘⇥` — touch down sends Command down + Tab (opens
macOS's app switcher), holding repeats Tab to cycle, lifting releases Command;
quick tap switches to the previous app, and the chord ends on disconnect,
backgrounding or error. Command maps to X11 `Super_L`/`Super_R` (X11 `Meta_L`
is not Command on macOS Screen Sharing), fixing sticky ⌘, UIKeyCommand chords,
software-keyboard ⌘ shortcuts and the app switcher. The app switcher is a
UIKit button that holds Command for at least 75 ms before release. Also:
continuous display fixes — Apple 003.889 Standard sessions arm `0x09`
AutoFrameBufferUpdate at interval 0 like Apple's viewer, non-Apple Standard
servers get an incremental `0x03` update request after every FramebufferUpdate,
the renderer drains tiles/cursor/video queued before `MetalCanvasView` exists
and no longer discards pending tiles when it creates the texture, decoded HEVC
frames hop to the main actor, media stalls fall back to the HP framebuffer
without failing the session, and a 4 s watchdog calls the new
`PortalSession.fallback_to_framebuffer()` when no HEVC frame decodes.
**Done (2027-01-01):** precise scrolling and hardware mouse/trackpad support —
Apple `0x17` kind 11 scroll-wheel builder and `Session::scroll_event` (phased
continuous point deltas with sub-point/line remainder accumulation and held
motionless `began` for touch/trackpad; unphased line-based notches for mouse
wheels; RFB wheel-button fallback for non-Apple servers) exposed through FFI as
`scroll_event`. Fixed two-finger touch scroll direction for natural scrolling.
On Apple `003.889` (Standard and High Performance), pointer button masks are
translated to Apple's button numbering (bit 1 right, bit 2 middle) and clicks
use `0x10` EncryptedInputEvent under the content/login key whenever the server
lists `0x10`. Mouse/trackpad input: hover moves the cursor, left/right/middle
click and drag via `.indirectPointer` touches (never raising the software
keyboard), Control-click right-clicks, wheel and two-finger trackpad scroll via
dedicated `.discrete`/`.continuous` pan recognizers, and optional pointer lock
(`prefersPointerLocked` via root-view-controller child anchor + `GCMouse`
relative motion) so pushing to the bottom edge reveals the Mac's hidden Dock;
Escape, the toolbar mouse button, or the banner releases back to the iPad
pointer (and the iPad's Dock). The bottom toolbar steps aside when the remote
cursor approaches the bottom edge. `UIApplicationSupportsIndirectInputEvents`
enabled; Settings toggle for mouse capture.
**Remaining:** external display, localization, export-compliance review,
TestFlight.

## 8. Testing & CI

- **Rust:** unit tests per module; golden session replays from `drp-cli record` (sanitized); neatvnc/TigerVNC Docker integration; `cargo-deny` license gate; `cargo llvm-cov` coverage target on `drp-protocol`.
- **Tailscale:** macOS-slice tests for `drp-tailscale` (node start/status/dial against a test tailnet with an auth key); SOCKS5 UDP round-trip test; xcframework validator in CI.
- **Swift:** keysym mapping and gesture state-machine unit tests; snapshot tests; UI test for connect flow against a mock session.
- **Manual matrix:** macOS 15 / 26 / 27, iPhone + iPad, LAN / Tailscale / cellular, Wi-Fi ↔ cellular handoff, Mac sleep/wake, app suspension/resume (loopback recovery).
- **CI:** GitHub Actions macOS runners; build xcframework + app for simulator; nightly device build; release workflow produces signed archive.

## 9. Licensing & Compliance

- Apache-2.0 with SPDX headers; `NOTICE` lists libtailscale (BSD-3), tunnelless-derived pipeline lessons (MIT), UniFFI-generated bindings (MPL-2.0), Rust crate attributions via `cargo-about`.
- `docs/provenance.md` records every third-party reference; clean-room rule: no GPL/AGPL/PolyForm code or prose in the repo; Apple VNC spec cited by link only.
- App Store: embedded userspace Tailscale needs no NetworkExtension entitlement; include `NSLocalNetworkUsageDescription` + `NSBonjourServices` (`_rfb._tcp`); export-compliance self-classification; review notes describing the embedded node.

## 10. Risks & Open Questions

| Risk | Mitigation |
|---|---|
| Apple High Performance protocol is reverse-engineered and version-skewed | Feature-detect, tolerate unknown messages/encodings, standard RFB fallback, golden captures per macOS version |
| `tailscale_dial` UDP is stream-framed (confirmed in source) | Media path uses SOCKS5 UDP ASSOCIATE via `tailscale_loopback`; TCP framebuffer fallback if UDP blocked |
| Loopback SOCKS5 listener reclaimed on iOS suspension | `onForeground()` probe + node restart (identity persists in state dir); status via in-memory `tailscale_status_json` |
| `tailscale_up` blocks / actor deadlock (tunnelless) | Never call `up()`; `start` + status polling only |
| libtailscale API is pre-1.0 C | Pin commit, wrap in `drp-tailscale`, validator in CI, upgrade checklist in ADR |
| Go runtime in-process (size/memory) | Accept ~30–50 MB overhead; measure in Phase 3; lazy node start |
| UniFFI frame-copy overhead | Tile deltas only; C shim for hot path if needed |
| Apple DH CBC-vs-ECB discrepancy between references | Resolve empirically against a real Mac in Phase 1 |
| iOS backgrounding suspends sessions | Idle-timer disable, state restoration, fast reconnect, teardown on background |
| App Review (remote control category) | Precedent exists (Screens, Jump, RealVNC, tunnelless); no VPN profile; review notes |
| Legacy protocol crypto | Tailscale WireGuard transport; prefer SRP; document threat model |

**Open questions to settle during implementation (not blocking):** bundle identifier and team ID; minimum iOS (18.0 assumed); whether the Tailscale xcframework is built in CI or vendored prebuilt; Go toolchain version pinning.

## Critical Files

- `rust/drp-protocol/src/lib.rs` — protocol core: wire, handshake, auth, record layer, encodings, framebuffer
- `rust/drp-tailscale/src/lib.rs` — libtailscale bindings, node lifecycle, status/login URL, `dial_tcp`, SOCKS5 UDP client
- `rust/drp-session/src/session.rs` — session state machine, `Transport` trait, event emission
- `rust/drp-ffi/src/lib.rs` — UniFFI surface (`PortalSession`, `TailscaleManager`, `SessionListener`, records)
- `scripts/build-tailscale.sh` — libtailscale c-archive → `Tailscale.xcframework` with privacy manifest and upload checks
