// SPDX-License-Identifier: Apache-2.0
import CoreGraphics
import Testing
@testable import DRP_Portal

/// Local zoom/pan geometry over the aspect-fit remote framebuffer.
struct ViewportTests {
    private let landscapeContainer = CGSize(width: 1000, height: 500)
    private let squareContent = CGSize(width: 1000, height: 1000)

    @Test func atFitTheRectMatchesAspectFit() {
        let viewport = Viewport()
        let rect = viewport.contentRect(container: landscapeContainer, content: squareContent)
        #expect(rect == AspectFit.rect(container: landscapeContainer, content: squareContent))
        #expect(!viewport.isZoomed)
    }

    @Test func scaleIsClampedBetweenFitAndMaximum() {
        #expect(Viewport.clampScale(0.5) == 1)
        #expect(Viewport.clampScale(1.5) == 1.5)
        #expect(Viewport.clampScale(100) == Viewport.maximumScale)
        #expect(Viewport.clampScale(.nan) == 1)
    }

    @Test func zoomingAboutTheCenterKeepsTheCenterContent() {
        let before = Viewport().contentRect(container: landscapeContainer, content: squareContent)
        let zoomed = Viewport().zoomed(
            to: 2,
            anchor: CGPoint(x: 500, y: 250),
            container: landscapeContainer,
            content: squareContent
        )
        let after = zoomed.contentRect(container: landscapeContainer, content: squareContent)
        #expect(abs(zoomed.scale - 2) < 1e-9)
        #expect(zoomed.isZoomed)
        #expect(abs(after.width - before.width * 2) < 0.001)
        #expect(abs(after.height - before.height * 2) < 0.001)
        #expect(abs(after.midX - before.midX) < 0.001)
        #expect(abs(after.midY - before.midY) < 0.001)
    }

    @Test func zoomingAboutAPointKeepsThatContentUnderTheAnchor() {
        let container = CGSize(width: 1000, height: 1000)
        let content = CGSize(width: 1000, height: 1000)
        let anchor = CGPoint(x: 300, y: 700)
        let before = Viewport().contentRect(container: container, content: content)
        let u = (anchor.x - before.minX) / before.width
        let v = (anchor.y - before.minY) / before.height

        let zoomed = Viewport().zoomed(
            to: 2.5,
            anchor: anchor,
            container: container,
            content: content
        )
        let after = zoomed.contentRect(container: container, content: content)
        #expect(abs((anchor.x - after.minX) / after.width - u) < 0.001)
        #expect(abs((anchor.y - after.minY) / after.height - v) < 0.001)
    }

    @Test func offsetIsClampedSoZoomedContentCoversTheContainer() {
        let zoomed = Viewport().zoomed(
            to: 2,
            anchor: .zero,
            container: landscapeContainer,
            content: squareContent
        )
        let rect = zoomed.contentRect(container: landscapeContainer, content: squareContent)
        #expect(rect.minX <= 0.001)
        #expect(rect.maxX >= landscapeContainer.width - 0.001)
        #expect(rect.minY <= 0.001)
        #expect(rect.maxY >= landscapeContainer.height - 0.001)
    }

    @Test func panningMovesTheContentAndClampsAtEdges() {
        // At 2× the content is 1000×1000 in a 1000×500 container: no
        // horizontal slack, 500 points of vertical travel.
        let zoomed = Viewport(scale: 2, offset: .zero)
        let base = zoomed.contentRect(container: landscapeContainer, content: squareContent)
        #expect(abs(base.minY + 250) < 0.001)

        let panned = zoomed.panned(
            by: CGPoint(x: 40, y: 100),
            container: landscapeContainer,
            content: squareContent
        )
        let pannedRect = panned.contentRect(container: landscapeContainer, content: squareContent)
        #expect(abs(pannedRect.minX - base.minX) < 0.001)
        #expect(abs(pannedRect.minY - (base.minY + 100)) < 0.001)

        let farDown = zoomed.panned(
            by: CGPoint(x: 100_000, y: 100_000),
            container: landscapeContainer,
            content: squareContent
        )
        let downRect = farDown.contentRect(container: landscapeContainer, content: squareContent)
        #expect(abs(downRect.minY) < 0.001)
        #expect(abs(downRect.minX) < 0.001)

        let farUp = zoomed.panned(
            by: CGPoint(x: -100_000, y: -100_000),
            container: landscapeContainer,
            content: squareContent
        )
        let upRect = farUp.contentRect(container: landscapeContainer, content: squareContent)
        #expect(abs(upRect.maxY - landscapeContainer.height) < 0.001)
    }

    @Test func panningDoesNothingAtFit() {
        let panned = Viewport().panned(
            by: CGPoint(x: 200, y: -150),
            container: landscapeContainer,
            content: squareContent
        )
        #expect(panned == Viewport())
    }

    @Test func normalizedOffsetIsResolutionIndependent() {
        let points = CGSize(width: 400, height: 800)
        let pixels = CGSize(width: 1200, height: 2400)
        let content = CGSize(width: 1000, height: 1000)
        let viewport = Viewport(scale: 2, offset: CGPoint(x: 0.1, y: 0))
        let inPoints = viewport.contentRect(container: points, content: content)
        let inPixels = viewport.contentRect(container: pixels, content: content)
        #expect(abs(inPixels.minX - inPoints.minX * 3) < 0.001)
        #expect(abs(inPixels.minY - inPoints.minY * 3) < 0.001)
        #expect(abs(inPixels.width - inPoints.width * 3) < 0.001)
        #expect(abs(inPixels.height - inPoints.height * 3) < 0.001)
    }

    @Test func zoomingBackToFitRecenters() {
        let zoomed = Viewport().zoomed(
            to: 3,
            anchor: .zero,
            container: landscapeContainer,
            content: squareContent
        )
        let fit = zoomed.zoomed(
            to: 1,
            anchor: CGPoint(x: 900, y: 400),
            container: landscapeContainer,
            content: squareContent
        )
        #expect(fit.scale == 1)
        #expect(fit.offset == .zero)
        #expect(!fit.isZoomed)
        #expect(fit.contentRect(container: landscapeContainer, content: squareContent)
            == AspectFit.rect(container: landscapeContainer, content: squareContent))
    }

    @Test func zoomIsClampedAtTheMaximum() {
        let zoomed = Viewport().zoomed(
            to: 1_000,
            anchor: CGPoint(x: 500, y: 250),
            container: landscapeContainer,
            content: squareContent
        )
        #expect(zoomed.scale == Viewport.maximumScale)
        let rect = zoomed.contentRect(container: landscapeContainer, content: squareContent)
        let fit = AspectFit.rect(container: landscapeContainer, content: squareContent)
        #expect(abs(rect.width - fit.width * Viewport.maximumScale) < 0.001)
    }

    @Test func zeroSizesFallBackSafely() {
        #expect(Viewport().contentRect(container: .zero, content: squareContent) == .zero)
        #expect(Viewport().contentRect(container: landscapeContainer, content: .zero) == .zero)
        let zoomed = Viewport().zoomed(
            to: 2,
            anchor: .zero,
            container: .zero,
            content: squareContent
        )
        #expect(zoomed.scale == 2)
        #expect(zoomed.offset == .zero)
    }
}
