// SPDX-License-Identifier: Apache-2.0
import Testing
@testable import DRP_Portal

/// Press and release wiring of the `⌘⇥` toolbar control.
@MainActor
struct AppSwitcherButtonTests {
    @Test func touchDownOpensSwitcherAndTouchUpReleasesIt() async throws {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)

        coordinator.touchDown()
        #expect(model.appSwitcherActive)
        try await Task.sleep(for: .milliseconds(100))
        coordinator.touchUp()
        #expect(!model.appSwitcherActive)
    }

    @Test func quickTapHoldsCommandBrieflyThenReleases() async throws {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)

        coordinator.touchDown()
        coordinator.touchUp()
        #expect(model.appSwitcherActive)
        try await Task.sleep(for: .milliseconds(150))
        #expect(!model.appSwitcherActive)
    }

    @Test func releaseImmediatelyEndsSwitcher() {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)
        coordinator.touchDown()
        coordinator.releaseImmediately()
        #expect(!model.appSwitcherActive)
    }

    @Test func touchUpWithoutTouchDownIsHarmless() {
        let model = PortalSessionModel()
        let coordinator = AppSwitcherButton.Coordinator(model: model)
        coordinator.touchUp()
        #expect(!model.appSwitcherActive)
    }
}
