// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// A live session to one Mac: connect, render, send input.
struct SessionScreen: View {
    let host: Host
    @State private var model = PortalSessionModel()
    @State private var password = ""
    @State private var needsPassword = false
    @State private var didStart = false
    @State private var appSwitcherTask: Task<Void, Never>?
    @Environment(\.scenePhase) private var scenePhase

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
                    .overlay { HardwareKeyboardView(model: model).ignoresSafeArea() }
                    .overlay { SoftwareKeyboardView(model: model).ignoresSafeArea() }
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
        // Keep the toolbar above the on-screen keyboard: ignore only the
        // container's bottom safe area, not the keyboard region.
        .overlay(alignment: .bottom) {
            if model.phase == .streaming {
                toolbar
            }
        }
        .ignoresSafeArea(.container, edges: .bottom)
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
        // The remote screen is the content: never let the device sleep on it.
        .onAppear { UIApplication.shared.isIdleTimerDisabled = true }
        .onDisappear {
            UIApplication.shared.isIdleTimerDisabled = false
            stopAppSwitcher()
        }
        // iOS suspends the process in the background, so the TCP session is
        // dead on return. Tear it down explicitly and reconnect on foreground
        // rather than waiting for a half-open socket to time out.
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .background:
                model.suspendForBackground()
            case .active:
                if model.needsReconnect { connect() }
            default:
                break
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            stickyModifier("control", keysym: Keysym.controlLeft, label: "Control")
            stickyModifier("option", keysym: Keysym.altLeft, label: "Option")
            stickyModifier("command", keysym: Keysym.metaLeft, label: "Command")
            stickyModifier("shift", keysym: Keysym.shiftLeft, label: "Shift")
            Spacer()
            if model.isZoomed {
                Button {
                    model.resetViewport()
                } label: {
                    Text("\(zoomPercent)%")
                        .font(.caption.monospacedDigit())
                }
                .accessibilityLabel("Zoom to fit")
                .accessibilityValue("\(zoomPercent) percent")
                .accessibilityHint("Fits the remote screen to the view")
            }
            appSwitcherButton
            Button {
                model.toggleSoftwareKeyboard()
            } label: {
                Image(systemName: "keyboard")
                    .foregroundStyle(model.softwareKeyboardVisible ? Color.accentColor : Color.primary)
            }
            .accessibilityLabel(model.softwareKeyboardVisible ? "Hide keyboard" : "Show keyboard")
            Button {
                model.requestRefresh()
            } label: { Image(systemName: "arrow.clockwise") }
                .accessibilityLabel("Refresh screen")
            Button {
                model.disconnect()
            } label: { Image(systemName: "xmark.circle.fill") }
                .accessibilityLabel("Disconnect")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.ultraThinMaterial, in: Capsule())
        .padding(.bottom, 24)
    }

    private var zoomPercent: Int {
        Int((model.viewport.scale * 100).rounded())
    }

    /// Tap sends Command+Tab to switch to the previous app; holding repeats Tab
    /// to cycle through the open apps and lifting releases Command to select.
    private var appSwitcherButton: some View {
        Text("⌘⇥")
            .font(.body.monospaced())
            .foregroundStyle(model.appSwitcherActive ? Color.accentColor : Color.primary)
            .padding(.vertical, 2)
            .padding(.horizontal, 2)
            .contentShape(Rectangle())
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in startAppSwitcherIfNeeded() }
                    .onEnded { _ in stopAppSwitcher() }
            )
            .accessibilityElement()
            .accessibilityAddTraits(.isButton)
            .accessibilityLabel("Switch apps")
            .accessibilityHint("Tap to switch to the previous app; hold to cycle through open apps")
            .accessibilityAction {
                model.switchToPreviousApp()
            }
    }

    private func startAppSwitcherIfNeeded() {
        guard !model.appSwitcherActive else { return }
        model.beginAppSwitcher()
        appSwitcherTask?.cancel()
        appSwitcherTask = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(450))
                guard !Task.isCancelled, model.appSwitcherActive else { break }
                model.cycleAppSwitcher()
            }
        }
    }

    private func stopAppSwitcher() {
        appSwitcherTask?.cancel()
        appSwitcherTask = nil
        model.endAppSwitcher()
    }

    /// A latched modifier: tap to hold it down on the Mac, tap again to let
    /// it up. It also releases itself after the next key press.
    private func stickyModifier(_ systemName: String, keysym: UInt32, label: String) -> some View {
        let latched = model.stickyModifiers.contains(keysym)
        return Button {
            model.toggleStickyModifier(keysym)
        } label: {
            Image(systemName: systemName)
                .foregroundStyle(latched ? Color.accentColor : Color.primary)
        }
        .accessibilityLabel(label)
        .accessibilityValue(latched ? "held" : "released")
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
