// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Recognises addresses that only the embedded Tailscale node can reach.
enum TailnetAddress {
    /// True for a Tailscale CGNAT IPv4 address (100.64.0.0/10), a Tailscale
    /// IPv6 address (fd7a:115c:a1e0::/48), or a MagicDNS name (`*.ts.net`).
    static func looksLikeTailnet(_ text: String) -> Bool {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.isEmpty { return false }
        if value.hasSuffix(".ts.net") { return true }
        if value.hasPrefix("fd7a:115c:a1e0:") { return true }

        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else {
            return false
        }
        // 100.64.0.0/10 = 100.64.0.0 through 100.127.255.255.
        return octets[0] == 100 && (64...127).contains(octets[1])
    }
}
