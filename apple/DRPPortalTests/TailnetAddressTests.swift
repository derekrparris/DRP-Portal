// SPDX-License-Identifier: Apache-2.0
import Testing
@testable import DRP_Portal

/// Tailnet address detection for auto-selecting the Tailscale transport.
struct TailnetAddressTests {
    @Test func cgnatIPv4Range() {
        #expect(TailnetAddress.looksLikeTailnet("100.64.0.1"))
        #expect(TailnetAddress.looksLikeTailnet("100.81.226.118"))
        #expect(TailnetAddress.looksLikeTailnet("100.127.255.254"))
        #expect(!TailnetAddress.looksLikeTailnet("100.63.255.255"))
        #expect(!TailnetAddress.looksLikeTailnet("100.128.0.1"))
        #expect(!TailnetAddress.looksLikeTailnet("192.168.1.20"))
        #expect(!TailnetAddress.looksLikeTailnet("10.0.0.5"))
    }

    @Test func magicDNSAndIPv6Prefix() {
        #expect(TailnetAddress.looksLikeTailnet("mac-studio.tail1234.ts.net"))
        #expect(TailnetAddress.looksLikeTailnet("  MAC-STUDIO.TAIL1234.TS.NET "))
        #expect(TailnetAddress.looksLikeTailnet("fd7a:115c:a1e0::1"))
        #expect(!TailnetAddress.looksLikeTailnet("mac-studio.local"))
        #expect(!TailnetAddress.looksLikeTailnet(""))
        #expect(!TailnetAddress.looksLikeTailnet("999.64.0.1"))
    }
}
