// SPDX-License-Identifier: Apache-2.0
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
