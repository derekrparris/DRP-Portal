// SPDX-License-Identifier: Apache-2.0
import UIKit

/// Translation from UIKit gesture recognizer values to the fields of Apple's
/// `0x17` GestureEvent.
///
/// The Mac expects the magnification/rotation since the previous event and an
/// IOHID-style phase bitmask (began 1, changed 2, ended 4, cancelled 8).
enum GestureMapping {
    /// The `mask` Apple's viewer sends with phase-carrying gesture events.
    static let defaultMask: UInt64 = 4

    /// IOHID phase bits for a gesture recognizer state; nil before the
    /// gesture has recognized.
    static func phase(for state: UIGestureRecognizer.State) -> UInt64? {
        switch state {
        case .began: 1
        case .changed: 2
        case .ended: 4
        case .cancelled, .failed: 8
        case .possible: nil
        default: nil
        }
    }

    /// Apple's rotate event counts counter-clockwise degrees, the opposite of
    /// UIKit's clockwise-positive radians.
    static func counterClockwiseDegrees(fromRadians radians: CGFloat) -> Double {
        -(Double(radians) * 180.0 / .pi)
    }

    /// Apple's magnify event carries AppKit's magnification delta (`0.1` =
    /// ten percent larger), while UIKit's pinch scale is a cumulative
    /// multiplier.
    static func magnification(from previousScale: CGFloat, to scale: CGFloat) -> Double {
        guard previousScale > 0 else { return 0 }
        return Double(scale / previousScale) - 1.0
    }
}
