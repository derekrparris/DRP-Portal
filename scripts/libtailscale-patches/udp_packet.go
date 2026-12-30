// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause
//
// DRP Portal patch: datagram-preserving UDP packet sockets for tsnet.
//
// `tailscale_listen_packet` binds a UDP port inside the tsnet userspace
// netstack, so outbound datagrams leave from that port. Apple's Screen
// Sharing media stack binds connected UDP sockets to the viewer's media port
// (5900 audio / 5901 video), so the viewer's UDP source port must equal the
// media port; the SOCKS5 UDP ASSOCIATE path uses gVisor's ephemeral port range
// (16000+) and is refused by the Mac.
//
// Datagrams are framed over an AF_LOCAL SOCK_STREAM socketpair:
//
//	byte[16] remote IP (IPv4-mapped IPv6 or plain IPv6)
//	u16_be    remote port
//	u32_be    payload length
//	byte[n]  payload

package main

/*
#include <errno.h>
*/
import "C"

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
)

// packetHeaderLen is the framing header length on the packet socketpair.
const packetHeaderLen = 16 + 2 + 4

// packetConns tracks the UDP packet sockets allocated via
// tailscale_listen_packet, keyed by the C-side fd.
var packetConns struct {
	mu sync.Mutex
	m  map[C.int]*packetConn
}

type packetConn struct {
	s  *server
	pc net.PacketConn
	r  *os.File
}

//export TsnetListenPacket
func TsnetListenPacket(sd C.int, network, addr *C.char, connOut *C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	pc, err := s.s.ListenPacket(C.GoString(network), C.GoString(addr))
	if err != nil {
		return s.recErr(err)
	}
	s.started = true

	fds, err := socketpair()
	if err != nil {
		pc.Close()
		return s.recErr(err)
	}

	p := &packetConn{
		s:  s,
		pc: pc,
		r:  os.NewFile(uintptr(fds[1]), "udp-packet-socketpair"),
	}
	fdC := C.int(fds[0])

	packetConns.mu.Lock()
	if packetConns.m == nil {
		packetConns.m = map[C.int]*packetConn{}
	}
	packetConns.m[fdC] = p
	packetConns.mu.Unlock()

	// Go -> C: read datagrams from the tailnet and frame them to the socketpair.
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			ua, ok := addr.(*net.UDPAddr)
			if !ok || ua.Port < 0 || ua.Port > 65535 {
				continue
			}
			ip16 := ua.IP.To16()
			if ip16 == nil {
				continue
			}
			out := make([]byte, packetHeaderLen+n)
			copy(out[0:16], ip16)
			binary.BigEndian.PutUint16(out[16:18], uint16(ua.Port))
			binary.BigEndian.PutUint32(out[18:22], uint32(n))
			copy(out[22:], buf[:n])
			if _, err := p.r.Write(out); err != nil {
				return
			}
		}
	}()

	// C -> Go: read framed datagrams from the socketpair and send them.
	go func() {
		hdr := make([]byte, packetHeaderLen)
		for {
			if _, err := io.ReadFull(p.r, hdr); err != nil {
				break
			}
			ip := make(net.IP, 16)
			copy(ip, hdr[0:16])
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			port := int(binary.BigEndian.Uint16(hdr[16:18]))
			n := binary.BigEndian.Uint32(hdr[18:22])
			if n > 1<<20 {
				break
			}
			payload := make([]byte, n)
			if _, err := io.ReadFull(p.r, payload); err != nil {
				break
			}
			_, _ = pc.WriteTo(payload, &net.UDPAddr{IP: ip, Port: port})
		}
		pc.Close()
	}()

	*connOut = fdC
	return 0
}
