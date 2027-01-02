# Provenance Log

Every third-party reference consulted while building DRP Portal is recorded
here. The clean-room rule: **no code or prose from GPL, AGPL, or
source-available non-commercial projects is copied into this repository.**
References are cited by link for protocol facts only.

| Date (UTC) | Reference | License | What was learned | Copied? |
|---|---|---|---|---|
| 2026-12-26 | [rfbproto spec](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst) | public spec | RFB 3.3/3.7/3.8 framing, encodings, pseudo-encodings | No — reimplemented from spec |
| 2026-12-26 | [iShareScreen `docs/apple_vnc_rfc.md`](https://github.com/renegadelink/iShareScreen/blob/main/docs/apple_vnc_rfc.md) | AGPL-3.0 | Reverse-engineered Apple High Performance extension: security types 30/33/35/36, prelude, `0x44f` rekey, AES-128-CBC record layer, Apple encodings, media path | No — protocol facts only, cited by link |
| 2026-12-26 | [neatvnc Apple DH](https://github.com/any1/neatvnc) | ISC | Apple DH (type 30) flow; used as CI test peer | No (test dependency only) |
| 2026-12-26 | [tailscale/libtailscale](https://github.com/tailscale/libtailscale) | BSD-3-Clause | C API surface, socketpair transport semantics, loopback SOCKS5, `tailscale_status_json` | Yes — linked as a library, attribution in NOTICE |
| 2026-12-26 | [tailscale/tailscale `tsnet`](https://github.com/tailscale/tailscale/tree/main/tsnet) | BSD-3-Clause | Loopback SOCKS5 UDP ASSOCIATE behaviour, tsnet dial semantics | No — behaviour verified from source |
| 2026-12-26 | [indiagrams/tunnelless](https://github.com/indiagrams/tunnelless) | MIT | libtailscale xcframework build + upload-time validation checklist; `tailscale_up` deadlock warning | Pipeline lessons only, attribution in NOTICE |
| 2026-12-26 | [OpenScreens](https://github.com/burakgon/OpenScreens) | GPL-3.0 | Feasibility signal only (iPhone/iPad High Performance client exists) | **No** |
| 2026-12-26 | [iVNC](https://github.com/hendkai/iVNC) | PolyForm Noncommercial | Feasibility signal only | **No** |
| 2026-12-29 | [zdesk `docs/apple-vnc-889.md`](https://github.com/andrewtheguy/zdesk/blob/main/docs/apple-vnc-889.md) and zdesk source | MIT | Measured Apple 003.889 behaviour: ClientInit `0xC1`, 12-byte SetEncryption(1), `0x09` push interval in µs, `0x451` layout header, `0x3e8`/`0x3e9`/`0x3ea` packed-row codecs, `0x450` cursor STORE/SELECT, `0x1f` clipboard, 22-byte extended ServerInit prefix | No — protocol facts only, cited by link |
| 2026-12-29 | [OpenScreens `docs/apple-screen-sharing-notes.md`](https://github.com/burakgon/OpenScreens/blob/main/docs/apple-screen-sharing-notes.md) | GPL-3.0 | ServerInit command bitmap bit ordering; MiscStatus codes; `0x0b` clipboard fetch; keyboard input source `0x1a` | **No** — protocol facts only |
| 2026-12-29 | [libtailscale](https://github.com/tailscale/libtailscale) @ `6e39932dde8ba75d13a79281cb0792d78e74e79f` | BSD-3-Clause | Public `tailscale.h` wrapper header; `tstestcontrol` test control server for offline tailnet tests | Yes — linked as a library |
| 2026-12-29 | [rootshell-vnc](https://github.com/kitknox/rootshell-vnc) `AppleSRPAuthenticatorTests.swift` | MIT | corecrypto-generated SRP-6a test vectors (`a`, `M1`, `K`, `M2`) used to verify our padded proof formula; confirmation that `N`, `g`, `A`, `B` are all left-padded to the modulus length in `M1` | No — test vectors only, attributed here |
| 2026-12-29 | [marionette `apple-screen-sharing.md`](https://github.com/fisher158163/marionette/blob/main/Docs/protocol/apple-screen-sharing.md) | MIT | SRP M1 padding formula cross-check; `0x10` pointer/key block layout; `0x450` cursor semantics; `0x81`/`0xc1` ClientInit; `0x451` layout flags | No — protocol facts only |
| 2026-12-29 | [RFC 3711 (SRTP)](https://www.rfc-editor.org/rfc/rfc3711) | IETF | SRTP/SRTCP key derivation (Appendix B.3) and AES-CM keystream (Appendix B.2) test vectors; ROC per SSRC | No — spec, vectors reproduced |
| 2026-12-29 | [RFC 7798 (HEVC over RTP)](https://www.rfc-editor.org/rfc/rfc7798) + Apple's DONL variant (zdesk docs) | IETF | Single NAL / Aggregation Packet / Fragmentation Unit framing; Apple's DONL placement for the four-strip stream | No — spec |
| 2026-12-29 | [zdesk `src/vnc_apple_media.rs`](https://github.com/andrewtheguy/zdesk/blob/main/src/vnc_apple_media.rs) | MIT | `0x1c` MediaStreamOptions offer layout (version 3, flags, UUID, SRTP keys, AVConference bplist/protobuf audio+video offers), `0x3f2` media reply messages 1/2/3, SRTP session-key labels, RTCP helpers, AAC-ELD config | No — protocol facts only |
| 2026-12-30 | [X11 `keysymdef.h`](https://gitlab.freedesktop.org/xorg/proto/xorgproto/-/blob/master/include/X11/keysymdef.h) | MIT (X11) | X11 keysym constants for the hardware-keyboard HID → keysym table (`Keysym.swift`); values checked against the installed header | No — constants only |
| 2026-12-31 | [marionette `apple-screen-sharing.md`](https://github.com/fisher158163/marionette/blob/main/Docs/protocol/apple-screen-sharing.md) (Gesture section) + [zdesk `docs/apple-vnc-889.md`](https://github.com/andrewtheguy/zdesk/blob/main/docs/apple-vnc-889.md) (`0x17` section) | MIT | `0x17` GestureEvent framing (`17 00 \|\| u16 rest_len \|\| u16 version \|\| u16 kind \|\| fields`) and kinds used here: 3 Magnify (version 2, `f64 by \|\| x \|\| y \|\| u64 phase \|\| u64 mask`), 5 Rotate (version 2, same with counter-clockwise degrees), 7 Look Up (version 1, `x \|\| y`); IOHID phase bits; sent only to a Mac whose ServerInit bitmap lists `0x17`; mask 4 | No — protocol facts only, cited by link |
| 2026-12-31 | [RFC 6143 (RFB)](https://www.rfc-editor.org/rfc/rfc6143.txt) §7.7.5–7.7.6 | IETF | TRLE/ZRLE tile encoding: CPIXEL rules (3 bytes for 32-bit true colour with depth ≤ 24), subencoding values (0 raw, 1 solid, 2–16 packed palette, 128 Plain RLE with one CPIXEL per run, 130–255 Palette RLE with `sub - 128` colours, 17–126 unused, 127/129 not allowed in ZRLE) | No — reimplemented from spec |
| 2026-12-31 | [zdesk `src/vnc_encodings.rs`](https://github.com/andrewtheguy/zdesk/blob/main/src/vnc_encodings.rs) | MIT | Cross-check of the ZRLE tile decoder: raw tiles are CPIXELs, Plain RLE carries a CPIXEL per run, palette RLE run-length continuation | No — protocol facts only, cited by link |
| 2026-12-31 | [noVNC #1696](https://github.com/novnc/noVNC/issues/1696), [RealVNC keyboard mapping to/from a Mac](https://help.realvnc.com/hc/en-us/articles/360002250597-Keyboard-Mapping-To-and-From-a-Mac), [Figment remote desktop shortcuts](https://figment.so/blog/mac-remote-desktop-keyboard-shortcuts) | MPL-2.0 / vendor docs | macOS Screen Sharing expects X11 `Super_L` (0xffeb) / `Super_R` (0xffec) for the Command key (`Meta_L` is not Command); `Super_L` arrives as left Command | No — protocol facts only, cited by link |
| 2026-12-31 | [OpenScreens `HardwareKeyboard.swift`](https://github.com/burakgon/OpenScreens/blob/main/Packages/OpenScreensKit/Sources/OpenScreensCore/Input/HardwareKeyboard.swift) and `RemoteSession.swift` | GPL-3.0 | Confirmation that HID 0xE3/0xE7 (Command) map to `Super_L`/`Super_R`, and that a synthetic shortcut chord is held about 75 ms so the remote system registers it | **No** — behavior only, cited by link |
| 2026-12-31 | [zdesk `docs/apple-vnc-889.md`](https://github.com/andrewtheguy/zdesk/blob/main/docs/apple-vnc-889.md) (AutoFrameBufferUpdate section) + [rootshell-vnc `ConnectionStateMachine.swift`](https://github.com/kitknox/rootshell-vnc/blob/main/Sources/RFBProtocol/StateMachine/ConnectionStateMachine.swift) | MIT | Apple's viewer arms `0x09` AutoFrameBufferUpdate at interval 0 in Standard mode as well as High Performance; a Mac pushes updates while armed, so poll `0x03` incremental requests only when `0x09` is not armed (standard RFB servers expect one request per update) | No — protocol facts only, cited by link |
| 2027-01-01 | [marionette `apple-screen-sharing.md`](https://github.com/fisher158163/marionette/blob/main/Docs/protocol/apple-screen-sharing.md) (Pointer, Encrypted input, Trackpad gestures and scrolling sections) | GPL-3.0 | `0x17` kind 11 scroll-wheel layout (58 bytes: `i16[3]` line, `i32[3]` 16.16 line, `i32[3]` point, `u32` phase/momentum/count/flags, `u16 x, y`); positive vertical point delta scrolls up (content moves down); phases 1/2/4; flags bit 1 continuous; `0x10` click count byte (`01` no button down, `03` count 1); Apple 003.889 button numbering (bit 1 right, bit 2 middle); move with `buttons=0` before click | **No** — protocol facts only, cited by link |
| 2027-01-01 | [zdesk `docs/apple-vnc-889.md`](https://github.com/andrewtheguy/zdesk/blob/main/docs/apple-vnc-889.md) ("A Mac scrolls by a distance") and `src/vnc_apple.rs` / `src/vnc.rs` | MIT | `0x17` kind 11 works in both Standard and High Performance modes on Macs listing `0x17` in ServerInit; RFB wheel bits only scroll for exact mask `0x08`/`0x10` (one point per pulse); one message per record on record-layer sessions; sub-point remainder accumulation and held motionless `began` | No — protocol facts only, cited by link |
| 2027-01-01 | [rootshell-vnc `TransportSession.swift`, `AppleScrollFallback.swift`, `AppleEncryptedInput.swift`](https://github.com/kitknox/rootshell-vnc) | MIT | `0x10` under the login session key on cleartext Standard sessions when ServerInit lists `0x10`; `pointerButtonMaskForWire` swaps bits 1/2 on 003.889 for both `0x05` and `0x10`; `0x17` precise scroll on Apple 003.889 with RFB wheel-button fallback | No — protocol facts only, cited by link |
| 2027-01-01 | Local CoreGraphics / AppKit verification on macOS 27.3.1 (`CGEvent` fields 11/12, 93/94, 96/97, 99, 88, 137; `NSEvent.scrollingDeltaX/Y`; `NSScrollView` on flipped document) | Apple SDK (local experiment) | Confirmed field 96 = vertical point delta, field 97 = horizontal point delta; positive field 96 scrolls up (content moves down), positive field 97 scrolls left (content moves right); field 11 = vertical line delta, field 12 = horizontal line delta | No — local experiment, facts only |
| 2027-01-01 | Apple WWDC20 session 10094 ("Handle trackpad and mouse input") and session 10617 ("Bring keyboard and mouse gaming to iPad") transcripts; `UIPointerLockState` / `prefersPointerLocked` documentation | Apple (public documentation) | `UIPanGestureRecognizer.allowedScrollTypesMask` (`.continuous` vs `.discrete`, `allowedTouchTypes = []` disables touch scrolling only); `UIApplicationSupportsIndirectInputEvents` (`indirectPointer` touch type, `transform` events with `numberOfTouches == 0`); `prefersPointerLocked` requires full-screen foregroundActive scene and root view controller; `UIPointerLockState.didChangeNotification` | No — API facts only |
| 2027-01-01 | [moonlight-ios `StreamView.m`, `ControllerSupport.m`, `StreamFrameViewController.m`](https://github.com/moonlight-stream/moonlight-ios) | GPL-3.0 | Separate `UIPanGestureRecognizer`s for `.discrete` and `.continuous` scroll; `GCMouse` `mouseMovedHandler` `deltaY` is up-positive; pointer lock requested only when a `GCMouse` is present and re-evaluated on mouse connect/disconnect | **No** — behavior facts only, cited by link |
| 2027-01-01 | [punktfunk `PointerLock.swift`, `StreamViewIOS.swift`](https://github.com/punktfunk/punktfunk) | Apache-2.0 | iPadOS grants pointer lock on a false→true edge of `prefersPointerLocked` via root view controller; Escape releases lock at system level; UIKit scroll pans keep working while locked and already apply Natural Scrolling; `GCMouse` buttons/motion gated on `pointerLockState.isLocked` | No — behavior facts only, cited by link |

## Rules

- When you consult a new reference, add a row before you write code.
- Do not paste spec prose into source comments; paraphrase and link.
- Test fixtures must be generated by our own recorder (`drp-cli record`) or
  synthesized; never commit third-party captures.

## Live observations against macOS `screensharingd` (2026-12-26)

Recorded from `drp probe` / trace runs against a local Mac with Screen Sharing on:

- Banner `RFB 003.889`; security types `04 1e 21 24 23` = 30, 33, 36, 35.
- Type 30 (Apple DH): challenge is 1028 bytes — `u16 generator=5`, `u16 key_len=512`,
  512-byte modulus (4096-bit group), 512-byte server public.
- Type 33 (RSA1/SRP): RSA1 init → 301-byte response (`u16 dir`, `u32 key_len=294`,
  DER SPKI 2048-bit RSA key); c2s1 (654 B) → 1165-byte SRP challenge body:
  `u32 step(=2) || u16 section_len(=1159) || u32 inner_len(=1155) || inner`, where
  `inner = u8 control(=0) || u16 N_len || N[512] || u16 g_len || g || u8 salt_len || salt ||
  u16 B_len || B || u64 iterations || u16 cap_len || cap`; observed
  iterations 19417, cap `mda=SHA-512,replay_detection,conf+int=ChaCha20-Poly1305,kdf=SALTED-SHA512-PBKDF2`.
  c2s2 (1080 B) → confirmation body `u32 step(=2) || u16 section_len || u32 inner_len ||
  %o M2(64) || %o server_iv(16) || %s options || u32 max_buffer_size`, then a
  **separate** `u32 SecurityResult`.
  On a wrong password the confirmation body is 6 bytes (`00 00 00 02 00 00`, step 2 with
  an empty section) and result = 1. On success the confirmation carries the 64-byte M2.
  The SRP-6a `M1` proof pads every group element (N, g, A, B) to the modulus length.
- Type 36 (direct SRP): the cleartext identity envelope framing is **not**
  confirmed — every variant tried closed the connection. Auto order now prefers
  33, then 30, then 36.
- Repeated failed auth attempts make `screensharingd` return an empty banner
  for a while (lockout/backoff). The client should surface a "wait and retry"
  hint instead of a generic failure.

## Live success against macOS `screensharingd` (2026-12-29)

First successful live login with real account credentials (`drp probe 127.0.0.1
--user derekparris --password …`), after two fixes:

- **M1 proof padding**: every group element (N, g, A, B) is left-padded to the
  modulus length before hashing. Without it the server rejected the proof with
  SecurityResult 1. Verified against corecrypto ccsrp test vectors.
- **Section-framed confirmation**: the server's final proof is
  `u32 step || u16 section_len || u32 inner_len || %o M2 || %o server_iv ||
  %s options || u32 max_buffer_size`, not a bare 64-byte M2.

Observed output (both plain and `--high-performance`):

```
protocol:      Apple3_889
security type: 33 (apple-rsa-srp)
auth method:   apple-rsa-srp
desktop:       3840x2160 "Derek's Mac Studio"
```

Both probes completed authentication and the ServerInit exchange against the live
Mac Studio.

First High Performance capture against the live Mac Studio (3840x2160, Apple
003.889, type 33, record layer active): the 5-frame capture decoded to a
3840x2160 PPM (8,197,304 non-black pixels, 45 distinct colours in a sampled
grid) — the `0x3ea` still-image codec decodes to real desktop content.
Channel-value analysis of the capture settles the `0x3ea` layout question: all
32 distinct channel values are exactly the 5-bit expansion set
`(v << 3) | (v >> 2)`, so `0x3ea` is **RGB 5-5-5** (bit 15 unused), not 5-6-5.
The 1.0 fps seen on that run was our own `0x09` AutoFrameBufferUpdate interval
(1,000,000 us, the native media-mode value); the Phase 4 framebuffer path now
arms at 0.

Live High Performance benchmark against the Mac Studio (release build,
`drp bench 127.0.0.1 --high-performance --frames 300`, 3840x2160): **300 frames
in 2.242 s = 133.8 fps**. That clears the Phase 4 exit criterion (30+ fps on
LAN). The earlier 10.3 fps was a debug build; the release build also has ARMv8
AES enabled for the record layer and the Vec-based ZlibStream.

Live exit-criterion tests (2026-12-29, release build, Mac Studio):
- Clipboard (client → Mac): `drp ... --high-performance --clipboard 'hello from DRP Portal'`
  reached the Mac — screensharingd log: `clipboard first read 21 bytes out of 21`,
  `cut text - declare user activity`, `SSAgent_SetPasteboardText_rpc size 21`.
- Resize: the first attempt got no `0x451` answer because the `0x1d` descriptor had
  zero physical size (`widthInMillimeters 0.000000` →
  `SLVirtualDisplayConfiguration ... Invalid size in millimeters` →
  `Unable to create display configuration`). Fixed: physical size is computed at
  264 dpi, rotations 7, and a resize narrows the armed/polled region to 1x1 before
  sending the dynamic descriptor.

Live resize retest (2026-12-29, release build, after the descriptor fix):
`drp capture ... --high-performance --frames 3 --resize 1920x1080 --out hp-resize.ppm`
printed `resize: requesting 1920x1080`, `resize: server applied 1920x1080`, and
`frame: 1920x1080 (2057228 non-black pixels, checksum 09e153b5113a92d2)`; the
written PPM is a valid 1920x1080 image with real desktop content. Phase 4 exit
criteria are now all confirmed live: 133.8 fps at 3840x2160, mid-session resize
(3840x2160 -> 1920x1080), and clipboard text to the Mac.

Live tailnet media test (2026-12-29, release build, embedded tsnet node):
`drp capture 100.81.226.118 --tailscale --adaptive-media --frames 30` →
`video access units=30 (keyframes=1) audio frames=50 errors=0`, `media rate:
30 video frame(s) in 463ms (64.8 fps)`.
The first attempt failed with ICMP port-unreachable because the Mac's
`avconferenced` binds *connected* UDP sockets `100.81.226.118:5900→<viewer>:5900`
and `:5901→<viewer>:5901`: the viewer's UDP source port must equal the media
port. The SOCKS5 UDP ASSOCIATE path uses gVisor's ephemeral range (≥16000), so
the fix binds the media port inside the tsnet netstack via a `tailscale_listen_packet`
patch to libtailscale (see `scripts/libtailscale-patches/`).
