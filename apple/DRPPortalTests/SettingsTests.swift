// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import DRP_Portal

/// `Settings` defaults and persistence.
@MainActor
struct SettingsTests {
    private func freshDefaults() -> UserDefaults {
        let name = "drp.portal.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        return defaults
    }

    @Test func naturalScrollingDefaultsToOn() {
        let settings = Settings(defaults: freshDefaults())
        #expect(settings.naturalScrolling)
    }

    @Test func naturalScrollingPersists() {
        let defaults = freshDefaults()
        let first = Settings(defaults: defaults)
        first.naturalScrolling = false

        // A new instance reading the same defaults sees the stored choice.
        let second = Settings(defaults: defaults)
        #expect(second.naturalScrolling == false)
    }

    @Test func storedTrueIsReadBack() {
        let defaults = freshDefaults()
        defaults.set(true, forKey: "settings.naturalScrolling")
        #expect(Settings(defaults: defaults).naturalScrolling)
    }

    @Test func showKeyboardOnTapDefaultsToOn() {
        let settings = Settings(defaults: freshDefaults())
        #expect(settings.showKeyboardOnTap)
    }

    @Test func showKeyboardOnTapPersists() {
        let defaults = freshDefaults()
        let first = Settings(defaults: defaults)
        first.showKeyboardOnTap = false

        let second = Settings(defaults: defaults)
        #expect(second.showKeyboardOnTap == false)
    }
}
