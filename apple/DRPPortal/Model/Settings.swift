// SPDX-License-Identifier: Apache-2.0
import Foundation
import Observation

/// User preferences that affect input and diagnostics.
///
/// Backed by `UserDefaults` (no secrets live here — passwords are in the
/// Keychain and the Tailscale node identity is in its own state directory).
@MainActor
@Observable
final class Settings {
    static let shared = Settings()

    private enum Key {
        static let naturalScrolling = "settings.naturalScrolling"
        static let showKeyboardOnTap = "settings.showKeyboardOnTap"
        static let captureMousePointer = "settings.captureMousePointer"
    }

    private let defaults: UserDefaults

    /// Two-finger drag scrolls the content the way the fingers move (the
    /// default, matching iOS) or the opposite way (matching a mouse wheel).
    var naturalScrolling: Bool {
        didSet { defaults.set(naturalScrolling, forKey: Key.naturalScrolling) }
    }

    /// Tapping the remote screen also shows the on-screen keyboard (the
    /// default). The keyboard button in the session toolbar always works.
    var showKeyboardOnTap: Bool {
        didSet { defaults.set(showKeyboardOnTap, forKey: Key.showKeyboardOnTap) }
    }

    /// When a mouse or trackpad is connected during a session, lock the iPad
    /// pointer to the session so relative mouse movement drives the Mac's
    /// cursor (and mousing to the bottom edge reveals the Mac's hidden Dock).
    /// Press Escape or tap the toolbar mouse button to release it.
    var captureMousePointer: Bool {
        didSet { defaults.set(captureMousePointer, forKey: Key.captureMousePointer) }
    }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        // `bool(forKey:)` is false for an absent key, so default to true when
        // the user has never chosen.
        if defaults.object(forKey: Key.naturalScrolling) == nil {
            self.naturalScrolling = true
        } else {
            self.naturalScrolling = defaults.bool(forKey: Key.naturalScrolling)
        }
        if defaults.object(forKey: Key.showKeyboardOnTap) == nil {
            self.showKeyboardOnTap = true
        } else {
            self.showKeyboardOnTap = defaults.bool(forKey: Key.showKeyboardOnTap)
        }
        if defaults.object(forKey: Key.captureMousePointer) == nil {
            self.captureMousePointer = true
        } else {
            self.captureMousePointer = defaults.bool(forKey: Key.captureMousePointer)
        }
    }
}
