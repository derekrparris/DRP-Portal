// SPDX-License-Identifier: Apache-2.0
import SwiftData
import SwiftUI

@main
struct DRPPortalApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .modelContainer(for: Host.self)
    }
}
