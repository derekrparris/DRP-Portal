// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import SwiftUI

/// Tailscale node status and sign-in.
///
/// The embedded tsnet node needs no app install and no VPN profile: the user
/// taps "Sign in", the auth URL opens in an in-app browser, and the node polls
/// until it is Running. Advanced users can paste an auth key or point at a
/// custom control URL (Headscale).
struct TailscaleSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var model: TailscaleModel
    @State private var loginPresenter = TailscaleLoginPresenter()
    @State private var loginFailed = false
    @State private var showingAdvanced = false
    @State private var authKey = ""
    @State private var controlURL = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Node") {
                    statusRow
                }

                if let authURL = model.authURL, case .needsLogin = model.phase {
                    Section("Sign in") {
                        Button("Sign in to Tailscale") {
                            guard let url = URL(string: authURL) else { return }
                            loginFailed = !loginPresenter.present(url: url)
                            if !loginFailed {
                                model.waitForRunning()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        if loginFailed {
                            Text("Could not open the sign-in page. Copy the URL below into a browser instead.")
                                .font(.footnote)
                                .foregroundStyle(.red)
                        }
                        Text(authURL)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }

                if case .running(let ips, let dnsName) = model.phase {
                    Section("Tailnet") {
                        LabeledContent("Hostname", value: model.hostname)
                        if !dnsName.isEmpty {
                            LabeledContent("MagicDNS", value: dnsName)
                        }
                        ForEach(ips, id: \.self) { ip in
                            LabeledContent("IP", value: ip)
                        }
                        LabeledContent("Peers", value: "\(model.peers.count)")
                    }
                    if !model.peers.isEmpty {
                        Section("Peers") {
                            ForEach(model.peers, id: \.id) { peer in
                                HStack {
                                    Circle()
                                        .fill(peer.online ? Color.green : Color.secondary.opacity(0.4))
                                        .frame(width: 8, height: 8)
                                    VStack(alignment: .leading) {
                                        Text(peer.hostname.isEmpty ? peer.dnsName : peer.hostname)
                                        Text(peer.dnsName)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                }

                if let error = model.lastError {
                    Section("Error") {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }

                Section {
                    DisclosureGroup("Advanced", isExpanded: $showingAdvanced) {
                        TextField("Auth key (tskey-…)", text: $authKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Control URL (e.g. https://headscale.example.com)", text: $controlURL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        Button("Apply and start") {
                            if !authKey.isEmpty {
                                model.setAuthKey(authKey)
                            }
                            model.start(controlURL: controlURL.isEmpty ? nil : controlURL)
                        }
                    }
                }

                if case .running = model.phase {
                    Section {
                        Button("Sign out", role: .destructive) {
                            model.signOut()
                        }
                    } footer: {
                        Text("Signing out deletes this device's Tailscale identity from the app's storage. Other apps and VPNs are unaffected.")
                    }
                }
            }
            .navigationTitle("Tailscale")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .task {
                if model.phase == .idle { model.start() }
            }
            .onChange(of: model.phase) { _, phase in
                // Dismiss the auth sheet once the node is up.
                if case .running = phase {
                    loginPresenter.cancel()
                }
            }
        }
    }

    @ViewBuilder
    private var statusRow: some View {
        switch model.phase {
        case .idle:
            Label("Not started", systemImage: "circle")
        case .starting:
            HStack(spacing: 8) {
                ProgressView()
                Text("Starting…")
            }
        case .needsLogin:
            Label("Sign in required", systemImage: "person.crop.circle.badge.questionmark")
        case .needsMachineAuth:
            Label("Waiting for admin approval", systemImage: "hourglass")
        case .running:
            Label("Connected", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        case .stopped:
            Label("Stopped", systemImage: "stop.circle")
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.red)
        }
    }
}
