// SPDX-License-Identifier: Apache-2.0
import Testing
import UIKit
@testable import DRP_Portal

/// UIKit gesture values → Apple `0x17` GestureEvent fields.
struct GestureMappingTests {
    @Test func phasesMatchIOHIDPhaseBits() {
        #expect(GestureMapping.phase(for: .began) == 1)
        #expect(GestureMapping.phase(for: .changed) == 2)
        #expect(GestureMapping.phase(for: .ended) == 4)
        #expect(GestureMapping.phase(for: .cancelled) == 8)
        #expect(GestureMapping.phase(for: .failed) == 8)
        #expect(GestureMapping.phase(for: .possible) == nil)
    }

    @Test func rotationIsCounterClockwiseDegrees() {
        // UIKit's rotation is clockwise-positive radians; Apple's event is
        // counter-clockwise-positive degrees.
        #expect(GestureMapping.counterClockwiseDegrees(fromRadians: .pi / 2) == -90)
        #expect(GestureMapping.counterClockwiseDegrees(fromRadians: -.pi / 2) == 90)
        #expect(GestureMapping.counterClockwiseDegrees(fromRadians: 0) == 0)
    }

    @Test func magnificationIsTheRelativeChange() {
        #expect(abs(GestureMapping.magnification(from: 1.0, to: 1.1) - 0.1) < 1e-9)
        #expect(abs(GestureMapping.magnification(from: 1.1, to: 1.21) - 0.1) < 1e-9)
        #expect(abs(GestureMapping.magnification(from: 1.0, to: 0.9) + 0.1) < 1e-9)
        #expect(GestureMapping.magnification(from: 0, to: 1.0) == 0)
    }
}
