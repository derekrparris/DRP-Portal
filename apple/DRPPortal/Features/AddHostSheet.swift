// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import SwiftData
import SwiftUI

/// Add or edit a Mac: name, address, port, username, password, auth mode,
/// transport, quality.
struct AddHostSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.modelContext) private var context

    /// The host being edited, or nil when adding a new one.
    private let host: Host?

    @State private var name: String
    @State private var address: String
    @State private var port: String
    @State private var username: String
    @State private var password: String
    @State private var authMode: AuthModeChoice
    @State private var quality: QualityChoice
    @State private var transport: TransportChoice

    /// Result of the last "Test connection" run.
    @State private var probeState: ProbeState = .idle

    private enum ProbeState: Equatable {
        case idle
        case running
        case ok(String)
        case failed(String)
    }

    init(host: Host? = nil) {
        self.host = host
        _name = State(initialValue: host?.name ?? "")
        _address = State(initialValue: host?.address ?? "")
        _port = State(initialValue: String(host?.port ?? 5900))
        _username = State(initialValue: host?.username ?? "")
        _password = State(initialValue: host.flatMap { Keychain.password(for: $0.id) } ?? "")
        _authMode = State(initialValue: host?.authMode ?? .auto)
        _quality = State(initialValue: host?.quality ?? .balanced)
        _transport = State(initialValue: host?.transport ?? .direct)
    }

    private var parsedPort: UInt16? {
        guard let value = UInt16(port.trimmingCharacters(in: .whitespaces)), value > 0 else {
            return nil
        }
        return value
    }

    private var canSave: Bool {
        !address.trimmingCharacters(in: .whitespaces).isEmpty && parsedPort != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Mac") {
                    TextField("Name (optional)", text: $name)
                    TextField("Hostname, tailnet name, or IP", text: $address)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .onChange(of: address) { _, newValue in
                            // A tailnet address is only reachable through the
                            // embedded tsnet node, not the system resolver.
                            if transport == .direct && TailnetAddress.looksLikeTailnet(newValue) {
                                transport = .tailscale
                            }
                        }
                    TextField("Port", text: $port).keyboardType(.numberPad)
                }
                Section("Account") {
                    TextField("Username", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $password)
                    Picker("Authentication", selection: $authMode) {
                        ForEach(AuthModeChoice.allCases) { Text($0.label).tag($0) }
                    }
                }
                Section {
                    Picker("Transport", selection: $transport) {
                        ForEach(TransportChoice.allCases) { Text($0.label).tag($0) }
                    }
                    Picker("Quality", selection: $quality) {
                        ForEach(QualityChoice.allCases) { Text($0.label).tag($0) }
                    }
                } header: {
                    Text("Connection")
                } footer: {
                    Text("Choose Tailscale for a tailnet name or 100.x address; Direct reaches the Mac on your local network.")
                }
                Section {
                    testConnectionRow
                } footer: {
                    probeFooter
                }
            }
            .navigationTitle(host == nil ? "Add Mac" : "Edit Mac")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }.disabled(!canSave)
                }
            }
        }
    }

    /// "Test connection": run the same handshake a session would, then
    /// disconnect. The probe blocks its thread, so it runs off the main actor.
    @ViewBuilder
    private var testConnectionRow: some View {
        switch probeState {
        case .idle:
            Button("Test connection") { testConnection() }
                .disabled(!canSave)
        case .running:
            HStack(spacing: 8) {
                ProgressView()
                Text("Testing…")
            }
        case .ok(let summary):
            Label(summary, systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
                .font(.footnote)
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
                .font(.footnote)
        }
    }

    @ViewBuilder
    private var probeFooter: some View {
        switch probeState {
        case .ok, .failed:
            Button("Test again") { testConnection() }
        default:
            EmptyView()
        }
    }

    private func testConnection() {
        guard let portValue = parsedPort else {
            probeState = .failed("Port must be between 1 and 65535.")
            return
        }
        probeState = .running
        let options = ConnectOptionsFfi(
            host: address.trimmingCharacters(in: .whitespaces),
            port: portValue,
            username: username,
            password: password,
            authMode: Self.authMode(authMode),
            transport: Self.transport(transport),
            quality: Self.quality(quality),
            adaptiveMedia: false
        )
        Task {
            let result = await Task.detached(priority: .userInitiated) {
                Result { try DRPFFI.probe(options: options) }
            }.value
            switch result {
            case .success(let info):
                probeState = .ok("\(info.desktopName) — \(info.width)×\(info.height), \(info.authMethod)")
            case .failure(let error):
                probeState = .failed(Self.message(for: error))
            }
        }
    }

    /// The generated error's `localizedDescription` is `String(reflecting:)`;
    /// pull the message out of the case instead.
    private static func message(for error: Error) -> String {
        if case ProbeError.Failed(let message) = error { return message }
        return error.localizedDescription
    }

    private static func authMode(_ choice: AuthModeChoice) -> AuthMode {
        switch choice {
        case .auto: .auto
        case .account: .account
        case .vncPassword: .vncPassword
        }
    }

    private static func transport(_ choice: TransportChoice) -> TransportConfig {
        switch choice {
        case .direct: .direct
        case .tailscale: .tailscale
        }
    }

    private static func quality(_ choice: QualityChoice) -> QualityPreset {
        switch choice {
        case .highPerformance: .highPerformance
        case .balanced: .balanced
        case .lowBandwidth: .lowBandwidth
        }
    }

    private func save() {
        let trimmedAddress = address.trimmingCharacters(in: .whitespaces)
        let finalName = name.isEmpty ? trimmedAddress : name
        let finalPort = Int(parsedPort ?? 5900)
        if let host {
            host.name = finalName
            host.address = trimmedAddress
            host.port = finalPort
            host.username = username
            host.authMode = authMode
            host.quality = quality
            host.transport = transport
            if !password.isEmpty { Keychain.save(password: password, for: host.id) }
        } else {
            let host = Host(
                name: finalName,
                address: trimmedAddress,
                port: finalPort,
                username: username,
                authMode: authMode,
                quality: quality,
                transport: transport
            )
            context.insert(host)
            if !password.isEmpty { Keychain.save(password: password, for: host.id) }
        }
        dismiss()
    }
}
