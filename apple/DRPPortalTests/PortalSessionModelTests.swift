// SPDX-License-Identifier: Apache-2.0
import CoreGraphics
import DRPFFI
import Testing
@testable import DRP_Portal

/// Session event → phase transitions.
@MainActor
struct PortalSessionModelTests {
    @Test func failureSurvivesTheFollowingClosedState() {
        let model = PortalSessionModel()
        model.handle(.error(message: "tailnet dial failed: dial: connection refused"))
        model.handle(.state(state: .closed))
        #expect(model.phase == .failed("tailnet dial failed: dial: connection refused"))
        #expect(model.lastError == "tailnet dial failed: dial: connection refused")
    }

    @Test func cleanCloseShowsClosed() {
        let model = PortalSessionModel()
        model.handle(.state(state: .streaming))
        model.handle(.state(state: .closed))
        #expect(model.phase == .closed)
    }

    @Test func infoCarriesGestureSupportAndGeometry() {
        let model = PortalSessionModel()
        model.handle(.info(info: SessionInfoFfi(
            protocol: "Apple3_889",
            authMethod: "apple-rsa-srp",
            desktopName: "Mock Mac",
            width: 1920,
            height: 1080,
            supportsGestures: true
        )))
        #expect(model.supportsGestures)
        #expect(model.desktopWidth == 1920)
        #expect(model.desktopHeight == 1080)
    }

    @Test func viewportZoomsPansAndResetsOverTheFramebuffer() {
        let model = PortalSessionModel()
        model.handle(.info(info: SessionInfoFfi(
            protocol: "Apple3_889",
            authMethod: "apple-rsa-srp",
            desktopName: "Mock Mac",
            width: 1000,
            height: 1000,
            supportsGestures: false
        )))
        let container = CGSize(width: 500, height: 500)
        model.zoomViewport(
            from: model.viewport,
            by: 2,
            anchor: CGPoint(x: 250, y: 250),
            container: container
        )
        #expect(model.isZoomed)
        #expect(abs(model.viewport.scale - 2) < 1e-9)

        let before = model.viewport.contentRect(container: container, content: model.contentSize)
        model.panViewport(by: CGPoint(x: 50, y: 0), container: container)
        let after = model.viewport.contentRect(container: container, content: model.contentSize)
        #expect(abs(after.minX - before.minX - 50) < 0.001)

        model.resetViewport()
        #expect(!model.isZoomed)
        #expect(model.viewport == Viewport())
    }

    @Test func disconnectResetsViewport() {
        let model = PortalSessionModel()
        model.handle(.info(info: SessionInfoFfi(
            protocol: "Apple3_889",
            authMethod: "apple-rsa-srp",
            desktopName: "Mock Mac",
            width: 1000,
            height: 1000,
            supportsGestures: false
        )))
        model.zoomViewport(
            from: model.viewport,
            by: 2,
            anchor: CGPoint(x: 250, y: 250),
            container: CGSize(width: 500, height: 500)
        )
        #expect(model.isZoomed)
        model.disconnect()
        #expect(!model.isZoomed)
        #expect(model.viewport == Viewport())
    }

    @Test func softwareKeyboardTogglesAndResets() {
        let model = PortalSessionModel()
        #expect(!model.softwareKeyboardVisible)
        model.showSoftwareKeyboard()
        #expect(model.softwareKeyboardVisible)
        model.hideSoftwareKeyboard()
        #expect(!model.softwareKeyboardVisible)
        model.toggleSoftwareKeyboard()
        #expect(model.softwareKeyboardVisible)
        model.disconnect()
        #expect(!model.softwareKeyboardVisible)
    }

    @Test func errorHidesSoftwareKeyboard() {
        let model = PortalSessionModel()
        model.showSoftwareKeyboard()
        model.handle(.error(message: "connection lost"))
        #expect(!model.softwareKeyboardVisible)
    }

    @Test func appSwitcherLifecycle() {
        let model = PortalSessionModel()
        model.toggleStickyModifier(Keysym.superLeft)
        #expect(model.stickyModifiers.contains(Keysym.superLeft))

        model.appSwitcherTapped()
        #expect(model.appSwitcherActive)
        #expect(model.stickyModifiers.isEmpty)

        model.appSwitcherTapped()
        #expect(model.appSwitcherActive)

        model.endAppSwitcher()
        #expect(!model.appSwitcherActive)

        model.beginAppSwitcher()
        #expect(model.appSwitcherActive)
        model.noteRemoteTap()
        #expect(!model.appSwitcherActive)
    }

    @Test func disconnectEndsAppSwitcher() {
        let model = PortalSessionModel()
        model.beginAppSwitcher()
        #expect(model.appSwitcherActive)
        model.disconnect()
        #expect(!model.appSwitcherActive)
    }
}
