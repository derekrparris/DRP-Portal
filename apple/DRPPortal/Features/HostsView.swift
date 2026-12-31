// SPDX-License-Identifier: Apache-2.0
import SwiftData
import SwiftUI

/// The host library: the app's root screen.
struct HostsView: View {
    @Environment(\.modelContext) private var context
    @Query(sort: \Host.lastConnectedAt, order: .reverse) private var hosts: [Host]
    @State private var showingAdd = false
    @State private var showingTailscale = false
    @State private var showingSettings = false
    @State private var editingHost: Host?
    @State private var tailscale = TailscaleModel.shared
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            Group {
                if hosts.isEmpty {
                    emptyState
                } else {
                    List {
                        ForEach(hosts) { host in
                            NavigationLink {
                                SessionScreen(host: host)
                            } label: {
                                HostRow(host: host)
                            }
                            .swipeActions(edge: .leading, allowsFullSwipe: false) {
                                Button {
                                    editingHost = host
                                } label: {
                                    Label("Edit", systemImage: "pencil")
                                }
                                .tint(.blue)
                            }
                            .swipeActions(edge: .trailing) {
                                Button("Delete", role: .destructive) {
                                    Keychain.delete(for: host.id)
                                    context.delete(host)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("DRP Portal")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        showingTailscale = true
                    } label: {
                        Label("Tailscale", systemImage: "network")
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showingAdd = true
                    } label: {
                        Label("Add Mac", systemImage: "plus")
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showingSettings = true
                    } label: {
                        Label("Settings", systemImage: "gearshape")
                    }
                }
            }
            .sheet(isPresented: $showingAdd) {
                AddHostSheet()
            }
            .sheet(item: $editingHost) { host in
                AddHostSheet(host: host)
            }
            .sheet(isPresented: $showingTailscale) {
                TailscaleSheet(model: tailscale)
            }
            .sheet(isPresented: $showingSettings) {
                SettingsView()
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .active {
                    tailscale.onForeground()
                }
            }
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Macs yet", systemImage: "rectangle.connected.to.line.below")
        } description: {
            Text("Turn on Screen Sharing on your Mac (System Settings → General → Sharing), then add it here.")
        } actions: {
            Button("Add your first Mac") { showingAdd = true }
                .buttonStyle(.borderedProminent)
        }
    }
}

private struct HostRow: View {
    let host: Host
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(host.name).font(.headline)
            Text("\(host.address):\(host.port)")
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
            Text("\(host.transport.label) · \(host.quality.label) · \(host.authMode.label)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}
