// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import SwiftUI

/// App settings: input behaviour, the Tailscale node, diagnostics and
/// attribution.
struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var settings = Settings.shared
    @State private var tailscale = TailscaleModel.shared
    @State private var showingTailscale = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Natural scrolling", isOn: $settings.naturalScrolling)
                    Toggle("Show keyboard on tap", isOn: $settings.showKeyboardOnTap)
                    Toggle("Capture mouse pointer", isOn: $settings.captureMousePointer)
                } header: {
                    Text("Input")
                } footer: {
                    Text("Tapping the remote screen with a finger shows the on-screen keyboard; the keyboard button in the session toolbar shows or hides it at any time. Pinch to zoom the view; drag with two fingers while zoomed to pan. With a mouse or trackpad, move to point, click to select, right-click (or Control-click) for context menus, and scroll with the wheel or two fingers. Capture mouse pointer locks the mouse to the Mac so pushing to the bottom edge reveals the Mac's hidden Dock; press Escape or tap the toolbar mouse button to get the iPad pointer (and iPad Dock) back. In High Performance sessions: rotate to turn and tap with three fingers to Look Up.")
                }

                Section("Tailscale") {
                    Button {
                        showingTailscale = true
                    } label: {
                        LabeledContent("Node") {
                            Text(tailscaleSummary)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section("Diagnostics") {
                    LabeledContent("Core version", value: protocolVersion())
                    LabeledContent("Protocols", value: "RFB 3.3 / 3.7 / 3.8, Apple 003.889")
                }

                Section("About") {
                    LabeledContent("Version", value: appVersion)
                    NavigationLink("Licenses & attribution") { LicensesView() }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(isPresented: $showingTailscale) {
                TailscaleSheet(model: tailscale)
            }
        }
    }

    private var tailscaleSummary: String {
        switch tailscale.phase {
        case .running(let ips, _): ips.first ?? "Connected"
        case .needsLogin: "Sign in required"
        case .starting: "Starting…"
        case .idle: "Not started"
        case .stopped: "Stopped"
        case .needsMachineAuth: "Awaiting approval"
        case .failed: "Error"
        }
    }

    private var appVersion: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "—"
        let build = info?["CFBundleVersion"] as? String ?? "—"
        return "\(short) (\(build))"
    }
}

/// The attribution the licences require, plus the clean-room statement.
struct LicensesView: View {
    var body: some View {
        List {
            Section("DRP Portal") {
                Text("Apache-2.0. An independent clean-room implementation; it contains no code from GPL, AGPL or source-available non-commercial projects.")
                    .font(.footnote)
            }
            Section("Third-party") {
                credit("libtailscale", "Tailscale Inc. — BSD-3-Clause. The embedded userspace Tailscale node.")
                credit("tunnelless", "Indiagram LLC — MIT. Reference for the libtailscale xcframework build and validation pipeline.")
                credit("UniFFI", "Mozilla — MPL-2.0. Generated Swift bindings.")
                credit("Rust crates", "See THIRD_PARTY_NOTICES.md in the repository for the full list and licences.")
            }
            Section("Protocol") {
                Text("The Apple Screen Sharing High Performance protocol behaviour was derived from public protocol documentation and packet captures. See docs/provenance.md.")
                    .font(.footnote)
            }
        }
        .navigationTitle("Licenses")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func credit(_ name: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(name).font(.headline)
            Text(detail).font(.caption).foregroundStyle(.secondary)
        }
    }
}
