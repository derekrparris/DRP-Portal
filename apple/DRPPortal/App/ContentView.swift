// SPDX-License-Identifier: Apache-2.0
import SwiftData
import SwiftUI

struct ContentView: View {
    var body: some View {
        HostsView()
    }
}

#Preview {
    ContentView()
        .modelContainer(for: Host.self, inMemory: true)
}
