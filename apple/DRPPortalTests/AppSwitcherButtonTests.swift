// SPDX-License-Identifier: Apache-2.0
import Testing
@testable import DRP_Portal

/// Tap wiring of the `⌃↓` toolbar control.
@MainActor
struct AppSwitcherButtonTests {
    @Test func firstTapOpensAppExposeAndNextTapCycles() {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)

        coordinator.tapped()
        #expect(model.appSwitcherActive)

        // Further taps keep App Exposé open and advance to the next app.
        coordinator.tapped()
        #expect(model.appSwitcherActive)
    }

    @Test func releaseImmediatelyEndsSwitcher() {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)
        coordinator.tapped()
        coordinator.releaseImmediately()
        #expect(!model.appSwitcherActive)
    }

    @Test func tappingRemoteWindowEndsOverview() {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)
        coordinator.tapped()
        #expect(model.appSwitcherActive)
        #expect(model.noteRemoteTap())
        #expect(!model.appSwitcherActive)
        #expect(!model.noteRemoteTap())
    }
}
