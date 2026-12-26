// SPDX-License-Identifier: Apache-2.0
import SwiftUI

/// A live session to one Mac: connect, render, send input.
struct SessionScreen: View {
    let host: Host
    @State private var model = PortalSessionModel()
    @State private var password = ""
    @State private var needsPassword = false
    @State private var didStart = false

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            switch model.phase {
            case .idle, .connecting:
                ProgressView("Connecting to \(host.name)…")
                    .foregroundStyle(.white)
            case .streaming:
                MetalCanvasView(model: model)
                    .ignoresSafeArea()
                    .overlay { RemoteInputView(model: model).ignoresSafeArea() }
                    .overlay(alignment: .bottom) { toolbar }
            case .failed(let message):
                VStack(spacing: 12) {
                    Image(systemName: "exclamationmark.triangle").font(.largeTitle)
                    Text("Could not connect").font(.headline)
                    Text(message).font(.footnote).multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                    Button("Retry") { connect() }.buttonStyle(.borderedProminent)
                }
                .padding(32)
            case .closed:
                VStack(spacing: 12) {
                    Text("Session ended").font(.headline)
                    Button("Reconnect") { connect() }.buttonStyle(.borderedProminent)
                }
            }
        }
        .navigationTitle(host.name)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            guard !didStart else { return }
            didStart = true
            password = Keychain.password(for: host.id) ?? ""
            if password.isEmpty && host.authMode != .auto {
                needsPassword = true
            } else {
                connect()
            }
        }
        .sheet(isPresented: $needsPassword) {
            PasswordPrompt(host: host, password: $password) {
                needsPassword = false
                connect()
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 16) {
            Button {
                model.sendKey(down: true, keysym: 0xffe3) // Control
                model.sendKey(down: false, keysym: 0xffe3)
            } label: { Image(systemName: "control") }
            Button {
                model.sendKey(down: true, keysym: 0xffe9) // Alt
                model.sendKey(down: false, keysym: 0xffe9)
            } label: { Image(systemName: "option") }
            Button {
                model.sendKey(down: true, keysym: 0xffe7) // Meta
                model.sendKey(down: false, keysym: 0xffe7)
            } label: { Image(systemName: "command") }
            Spacer()
            Button {
                model.requestRefresh()
            } label: { Image(systemName: "arrow.clockwise") }
            Button {
                model.disconnect()
            } label: { Image(systemName: "xmark.circle.fill") }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(.ultraThinMaterial, in: Capsule())
        .padding(.bottom, 24)
    }

    private func connect() {
        model.connect(host: host, password: password)
    }
}

private struct PasswordPrompt: View {
    let host: Host
    @Binding var password: String
    let onConnect: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("Password for \(host.name)") {
                    SecureField("Password", text: $password)
                }
            }
            .navigationTitle("Connect")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Connect") { onConnect() }
                        .disabled(password.isEmpty)
                }
            }
        }
        .presentationDetents([.medium])
    }
}
