// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import SwiftData
import SwiftUI

/// Add a Mac: name, address, port, username, password, auth mode, quality.
struct AddHostSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.modelContext) private var context

    @State private var name = ""
    @State private var address = ""
    @State private var port = "5900"
    @State private var username = ""
    @State private var password = ""
    @State private var authMode: AuthModeChoice = .auto
    @State private var quality: QualityChoice = .balanced
    @State private var transport: TransportChoice = .direct

    /// Result of the last "Test connection" run.
    @State private var probeState: ProbeState = .idle

    private enum ProbeState: Equatable {
        case idle
        case running
        case ok(String)
        case failed(String)
    }

    private var canSave: Bool {
        !address.trimmingCharacters(in: .whitespaces).isEmpty && (Int(port) ?? 0) > 0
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
                Section("Connection") {
                    Picker("Transport", selection: $transport) {
                        ForEach(TransportChoice.allCases) { Text($0.label).tag($0) }
                    }
                    Picker("Quality", selection: $quality) {
                        ForEach(QualityChoice.allCases) { Text($0.label).tag($0) }
                    }
                }
                Section {
                    testConnectionRow
                } footer: {
                    probeFooter
                }
            }
            .navigationTitle("Add Mac")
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
        probeState = .running
        let options = ConnectOptionsFfi(
            host: address.trimmingCharacters(in: .whitespaces),
            port: UInt16(Int(port) ?? 5900),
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
        let host = Host(
            name: name.isEmpty ? address : name,
            address: address.trimmingCharacters(in: .whitespaces),
            port: Int(port) ?? 5900,
            username: username,
            authMode: authMode,
            quality: quality,
            transport: transport
        )
        context.insert(host)
        if !password.isEmpty { Keychain.save(password: password, for: host.id) }
        dismiss()
    }
}
