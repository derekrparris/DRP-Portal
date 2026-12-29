// SPDX-License-Identifier: Apache-2.0
import Foundation
import SwiftData

/// A Mac the user can connect to.
@Model
final class Host {
    var id: UUID
    var name: String
    /// Hostname, tailnet name, or IP address.
    var address: String
    var port: Int
    var username: String
    var authModeRaw: String
    var qualityRaw: String
    /// "direct" or "tailscale" — how to reach the host.
    var transportRaw: String = TransportChoice.direct.rawValue
    var lastConnectedAt: Date?
    var createdAt: Date

    init(
        name: String,
        address: String,
        port: Int = 5900,
        username: String = "",
        authMode: AuthModeChoice = .auto,
        quality: QualityChoice = .balanced,
        transport: TransportChoice = .direct
    ) {
        self.id = UUID()
        self.name = name
        self.address = address
        self.port = port
        self.username = username
        self.authModeRaw = authMode.rawValue
        self.qualityRaw = quality.rawValue
        self.transportRaw = transport.rawValue
        self.createdAt = .now
    }

    var transport: TransportChoice {
        get { TransportChoice(rawValue: transportRaw) ?? .direct }
        set { transportRaw = newValue.rawValue }
    }

    var authMode: AuthModeChoice {
        get { AuthModeChoice(rawValue: authModeRaw) ?? .auto }
        set { authModeRaw = newValue.rawValue }
    }

    var quality: QualityChoice {
        get { QualityChoice(rawValue: qualityRaw) ?? .balanced }
        set { qualityRaw = newValue.rawValue }
    }
}

enum AuthModeChoice: String, CaseIterable, Identifiable {
    case auto, account, vncPassword
    var id: String { rawValue }
    var label: String {
        switch self {
        case .auto: "Automatic"
        case .account: "Mac account"
        case .vncPassword: "VNC password"
        }
    }
}

enum TransportChoice: String, CaseIterable, Identifiable {
    case direct, tailscale
    var id: String { rawValue }
    var label: String {
        switch self {
        case .direct: "Direct (LAN / IP)"
        case .tailscale: "Tailscale"
        }
    }
}

enum QualityChoice: String, CaseIterable, Identifiable {
    case highPerformance, balanced, lowBandwidth
    var id: String { rawValue }
    var label: String {
        switch self {
        case .highPerformance: "High performance"
        case .balanced: "Balanced"
        case .lowBandwidth: "Low bandwidth"
        }
    }
}
