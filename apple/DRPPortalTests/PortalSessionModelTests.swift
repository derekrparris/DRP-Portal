// SPDX-License-Identifier: Apache-2.0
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
}
