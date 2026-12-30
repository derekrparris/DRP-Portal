#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Apply DRP Portal's local patches to the pinned libtailscale source tree.

Adds `tailscale_listen_packet`: a datagram-preserving UDP packet socket bound
to a chosen port inside the tsnet userspace netstack. Apple's Screen Sharing
media stack binds connected UDP sockets to the viewer's media port, so the
viewer's source port must equal the media port (5900 audio, 5901 video); the
SOCKS5 UDP ASSOCIATE path picks an ephemeral port and is refused.

Idempotent: running it again on an already-patched tree is a no-op.
"""
import pathlib
import shutil
import sys

root = pathlib.Path(sys.argv[1]).resolve()  # vendor/libtailscale
here = pathlib.Path(__file__).resolve().parent

# 1. The Go file with TsnetListenPacket.
src = here / "udp_packet.go"
dst = root / "udp_packet.go"
if not dst.exists() or dst.read_bytes() != src.read_bytes():
    shutil.copyfile(src, dst)
    print("--- applied udp_packet.go")

# 2. tailscale.c: extern declaration + wrapper.
c_path = root / "tailscale.c"
c = c_path.read_text()
if "TsnetListenPacket" not in c:
    anchor = "extern int TsnetEnableFunnelToLocalhostPlaintextHttp1(int sd, int localhostPort);"
    if anchor not in c:
        sys.exit("ERROR: tailscale.c anchor not found")
    c = c.replace(
        anchor,
        anchor + "\nextern int TsnetListenPacket(int sd, char* net, char* addr, int* connOut);",
        1,
    )
    c = c.rstrip() + """

int tailscale_listen_packet(tailscale sd, const char* network, const char* addr, tailscale_conn* conn_out) {
\treturn TsnetListenPacket(sd, (char*)network, (char*)addr, (int*)conn_out);
}
"""
    c_path.write_text(c)
    print("--- patched tailscale.c (tailscale_listen_packet)")

# 3. tailscale.h: public declaration.
h_path = root / "tailscale.h"
h = h_path.read_text()
if "tailscale_listen_packet" not in h:
    anchor = "#ifdef __cplusplus\n}\n#endif"
    if anchor not in h:
        sys.exit("ERROR: tailscale.h anchor not found")
    decl = """// tailscale_listen_packet binds a UDP port inside the tsnet userspace
// netstack and returns a socketpair fd for framed datagrams.
//
// The Mac's media stack expects the viewer's UDP source port to equal the
// media port (5900 audio / 5901 video). network is "udp4"/"udp6", addr is
// "ip:port" (an empty host is not accepted; pass the node's tailnet IP).
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_listen_packet(tailscale sd, const char* network, const char* addr, tailscale_conn* conn_out);

"""
    h = h.replace(anchor, decl + anchor, 1)
    h_path.write_text(h)
    print("--- patched tailscale.h (tailscale_listen_packet)")
