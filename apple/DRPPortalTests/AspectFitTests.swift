// SPDX-License-Identifier: Apache-2.0
import CoreGraphics
import Testing
@testable import DRP_Portal

/// Aspect-fit mapping between a framebuffer and the view/drawable.
struct AspectFitTests {
    @Test func wideContentLetterboxesOnTheSides() {
        let rect = AspectFit.rect(
            container: CGSize(width: 2000, height: 922),
            content: CGSize(width: 3840, height: 2160)
        )
        #expect(abs(rect.height - 922) < 0.01)
        #expect(abs(rect.width - 3840.0 * 922.0 / 2160.0) < 0.01)
        #expect(abs(rect.minX - (2000 - rect.width) / 2) < 0.01)
        #expect(rect.minY == 0)
    }

    @Test func tallContentLetterboxesOnTheSides() {
        let rect = AspectFit.rect(
            container: CGSize(width: 1000, height: 1000),
            content: CGSize(width: 1000, height: 2000)
        )
        #expect(rect.width == 500)
        #expect(rect.height == 1000)
        #expect(rect.minX == 250)
        #expect(rect.minY == 0)
    }

    @Test func clipRectMapsToNormalizedDeviceCoordinates() {
        let clip = AspectFit.clipRect(
            container: CGSize(width: 2000, height: 922),
            content: CGSize(width: 3840, height: 2160)
        )
        let expectedHalfWidth = Float(3840.0 * 922.0 / 2160.0 / 2000.0)
        #expect(abs(clip.x + expectedHalfWidth) < 0.001)
        #expect(abs(clip.z - expectedHalfWidth) < 0.001)
        #expect(clip.w == 1)
        #expect(clip.y == -1)
    }

    @Test func clipRectMatchesFullViewWhenAspectsMatch() {
        let clip = AspectFit.clipRect(
            container: CGSize(width: 1000, height: 500),
            content: CGSize(width: 3840, height: 1920)
        )
        #expect(abs(clip.x + 1) < 0.001)
        #expect(abs(clip.y + 1) < 0.001)
        #expect(abs(clip.z - 1) < 0.001)
        #expect(abs(clip.w - 1) < 0.001)
    }

    @Test func clipRectMapsARectThatExtendsPastTheContainer() {
        let clip = AspectFit.clipRect(
            rect: CGRect(x: -500, y: -250, width: 2000, height: 1000),
            container: CGSize(width: 1000, height: 500)
        )
        #expect(abs(clip.x + 2) < 0.001)
        #expect(abs(clip.y + 2) < 0.001)
        #expect(abs(clip.z - 2) < 0.001)
        #expect(abs(clip.w - 2) < 0.001)
    }

    @Test func emptyRectFallsBackToFullView() {
        #expect(AspectFit.clipRect(rect: .zero, container: CGSize(width: 100, height: 100))
            == SIMD4<Float>(-1, -1, 1, 1))
    }

    @Test func zeroSizesFallBackSafely() {
        #expect(AspectFit.rect(container: .zero, content: CGSize(width: 10, height: 10)) == .zero)
        #expect(AspectFit.rect(container: CGSize(width: 10, height: 10), content: .zero) == .zero)
        #expect(AspectFit.clipRect(container: .zero, content: CGSize(width: 10, height: 10))
            == SIMD4<Float>(-1, -1, 1, 1))
    }
}
