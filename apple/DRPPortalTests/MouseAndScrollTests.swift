// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import Testing
import UIKit
@testable import DRP_Portal

@MainActor
struct MouseAndScrollTests {
    @Test func fingerScrollFollowsNaturalScrollingSetting() {
        // Natural on: fingers drag down -> content moves down (positive dy).
        let naturalDown = ScrollMapping.fingerContentDelta(dx: 0, dy: 30, natural: true)
        #expect(naturalDown.y == 30)
        // Natural off: fingers drag down -> content moves up (negative dy).
        let classicDown = ScrollMapping.fingerContentDelta(dx: 0, dy: 30, natural: false)
        #expect(classicDown.y == -30)
        // Horizontal matches the same rule.
        #expect(ScrollMapping.fingerContentDelta(dx: 20, dy: 0, natural: true).x == 20)
        #expect(ScrollMapping.fingerContentDelta(dx: 20, dy: 0, natural: false).x == -20)
    }

    @Test func pointerScrollPassesUIKitDirectionThrough() {
        // UIKit already applies Natural Scrolling: positive translation.y
        // scrolls up (content moves down), positive translation.x scrolls left.
        let up = ScrollMapping.pointerContentDelta(dx: 0, dy: 15)
        #expect(up.y == 15)
        let left = ScrollMapping.pointerContentDelta(dx: 12, dy: 0)
        #expect(left.x == 12)
    }

    @Test func pointerButtonMaskMapsToRFBButtons() {
        #expect(RemoteInputView.Coordinator.rfbButtons(from: .primary) == 1)
        #expect(RemoteInputView.Coordinator.rfbButtons(from: .secondary) == 4)
        #expect(RemoteInputView.Coordinator.rfbButtons(from: .button(3)) == 2)
        #expect(RemoteInputView.Coordinator.rfbButtons(from: [.primary, .secondary]) == 5)
    }

    @Test func relativeMouseDeltaMovesDownForPositiveScreenY() {
        let content = CGSize(width: 2000, height: 1000)
        let container = CGSize(width: 1000, height: 500)
        var remainder = CGPoint.zero
        // Start at center (1000, 500); move mouse down by 10 screen points.
        let (next, step) = RelativeMouseMapping.advance(
            position: CGPoint(x: 1000, y: 500),
            delta: CGPoint(x: 0, y: 10),
            remainder: &remainder,
            container: container,
            content: content,
            viewport: Viewport()
        )
        #expect(step.y > 0)
        #expect(next.y > 500)
        #expect(step.x == 0)
    }

    @Test func relativeMouseDeltaClampsToFramebufferAndKeepsRemainder() {
        let content = CGSize(width: 1000, height: 1000)
        let container = CGSize(width: 1000, height: 1000)
        var remainder = CGPoint.zero
        // Push far past the bottom-right corner: clamps to content - 1.
        let (clamped, _) = RelativeMouseMapping.advance(
            position: CGPoint(x: 990, y: 990),
            delta: CGPoint(x: 500, y: 500),
            remainder: &remainder,
            container: container,
            content: content,
            viewport: Viewport()
        )
        #expect(clamped.x == 999)
        #expect(clamped.y == 999)

        // Sub-pixel motion accumulates instead of vanishing.
        remainder = .zero
        let start = CGPoint(x: 100, y: 100)
        var pos = start
        for _ in 0..<20 {
            let (next, _) = RelativeMouseMapping.advance(
                position: pos,
                delta: CGPoint(x: 0.2, y: 0),
                remainder: &remainder,
                container: container,
                content: content,
                viewport: Viewport()
            )
            pos = next
        }
        #expect(pos.x > start.x, "tiny repeated deltas accumulate into movement")
    }

    @Test func pointerEdgeStateHidesAndRestoresToolbar() {
        let model = PortalSessionModel()
        model.handle(.info(info: SessionInfoFfi(
            protocol: "Apple3_889",
            authMethod: "apple-rsa-srp",
            desktopName: "Mock Mac",
            width: 1000,
            height: 1000,
            supportsGestures: true
        )))
        #expect(!model.toolbarHidden)
        // Approaching the bottom edge auto-hides; moving away restores it.
        model.sendPointer(buttons: 0, x: 500, y: 950)
        #expect(model.toolbarHidden)
        model.sendPointer(buttons: 0, x: 500, y: 400)
        #expect(!model.toolbarHidden)
        // Manual hide stays hidden regardless of cursor position until toggled.
        model.toggleToolbarHidden()
        #expect(model.toolbarHidden)
        model.sendPointer(buttons: 0, x: 500, y: 950)
        model.sendPointer(buttons: 0, x: 500, y: 400)
        #expect(model.toolbarHidden)
        model.toggleToolbarHidden()
        #expect(!model.toolbarHidden)
        // Tapping the handle while still near the edge shows it until the next approach.
        model.sendPointer(buttons: 0, x: 500, y: 950)
        #expect(model.toolbarHidden)
        model.toggleToolbarHidden()
        #expect(!model.toolbarHidden)
        model.sendPointer(buttons: 0, x: 500, y: 400)
        model.sendPointer(buttons: 0, x: 500, y: 960)
        #expect(model.toolbarHidden)
    }

    @Test func captureMousePointerSettingDefaultsOnAndPersists() {
        let name = "drp.portal.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        #expect(Settings(defaults: defaults).captureMousePointer)
        let first = Settings(defaults: defaults)
        first.captureMousePointer = false
        #expect(!Settings(defaults: defaults).captureMousePointer)
    }

    @Test func releasePointerLockClearsLockedFlag() {
        let model = PortalSessionModel()
        model.pointerLocked = true
        model.releasePointerLock()
        #expect(!model.pointerLocked)
    }
}
