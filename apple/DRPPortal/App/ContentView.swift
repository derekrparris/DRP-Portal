// SPDX-License-Identifier: Apache-2.0
import SwiftUI

/// Phase 0 placeholder shell. Replaced by HostsView in Phase 2.
struct ContentView: View {
    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Image(systemName: "rectangle.connected.to.line.below")
                    .font(.system(size: 56, weight: .light))
                    .foregroundStyle(.tint)
                Text("DRP Portal")
                    .font(.largeTitle.bold())
                Text("Control your Mac from your iPhone or iPad.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Text("Phase 0 scaffold")
                    .font(.caption.monospaced())
                    .foregroundStyle(.tertiary)
            }
            .padding(32)
            .navigationTitle("DRP Portal")
        }
    }
}

#Preview {
    ContentView()
}
