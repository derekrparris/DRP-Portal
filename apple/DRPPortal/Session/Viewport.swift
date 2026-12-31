// SPDX-License-Identifier: Apache-2.0
import CoreGraphics

/// Local zoom and pan over the aspect-fit remote framebuffer.
///
/// `scale` is the magnification over the aspect-fit rectangle (`1` = fit)
/// and `offset` is the pan from the centered position as a fraction of the
/// container size, so the same viewport maps identically whether it is
/// applied in points (touch input) or drawable pixels (Metal).
struct Viewport: Equatable {
    static let minimumScale: CGFloat = 1
    static let maximumScale: CGFloat = 12

    var scale: CGFloat = 1
    var offset: CGPoint = .zero

    var isZoomed: Bool { scale > Self.minimumScale + 0.001 }

    /// The displayed rectangle in container coordinates. It may extend
    /// beyond the container when zoomed.
    func contentRect(container: CGSize, content: CGSize) -> CGRect {
        guard container.width > 0, container.height > 0 else { return .zero }
        let fit = AspectFit.rect(container: container, content: content)
        guard fit.width > 0, fit.height > 0 else { return .zero }
        let size = CGSize(
            width: fit.width * Self.clampScale(scale),
            height: fit.height * Self.clampScale(scale)
        )
        let clamped = clampedOffset(container: container, content: content)
        return CGRect(
            x: (container.width - size.width) / 2 + clamped.x * container.width,
            y: (container.height - size.height) / 2 + clamped.y * container.height,
            width: size.width,
            height: size.height
        )
    }

    /// The viewport with `scale` changed, keeping the content under `anchor`
    /// (in container coordinates) fixed. The offset is clamped so the
    /// zoomed content still covers the viewport where it can.
    func zoomed(to newScale: CGFloat, anchor: CGPoint, container: CGSize, content: CGSize) -> Viewport {
        let target = Self.clampScale(newScale)
        let fit = AspectFit.rect(container: container, content: content)
        let current = contentRect(container: container, content: content)
        guard container.width > 0, container.height > 0,
              fit.width > 0, fit.height > 0,
              current.width > 0, current.height > 0 else {
            return Viewport(scale: target, offset: .zero)
        }
        let u = (anchor.x - current.minX) / current.width
        let v = (anchor.y - current.minY) / current.height
        let size = CGSize(width: fit.width * target, height: fit.height * target)
        let origin = CGPoint(x: anchor.x - u * size.width, y: anchor.y - v * size.height)
        let centered = CGPoint(
            x: (container.width - size.width) / 2,
            y: (container.height - size.height) / 2
        )
        let next = Viewport(
            scale: target,
            offset: CGPoint(
                x: (origin.x - centered.x) / container.width,
                y: (origin.y - centered.y) / container.height
            )
        )
        return Viewport(
            scale: target,
            offset: next.clampedOffset(container: container, content: content)
        )
    }

    /// Translate the view by `translation` container points, as when the
    /// fingers move the picture with them. Clamped to the content bounds.
    func panned(by translation: CGPoint, container: CGSize, content: CGSize) -> Viewport {
        guard container.width > 0, container.height > 0 else { return self }
        let next = Viewport(
            scale: Self.clampScale(scale),
            offset: CGPoint(
                x: offset.x + translation.x / container.width,
                y: offset.y + translation.y / container.height
            )
        )
        return Viewport(
            scale: next.scale,
            offset: next.clampedOffset(container: container, content: content)
        )
    }

    static func clampScale(_ value: CGFloat) -> CGFloat {
        guard value.isFinite else { return minimumScale }
        if value <= minimumScale + 0.001 { return minimumScale }
        return min(value, maximumScale)
    }

    private func clampedOffset(container: CGSize, content: CGSize) -> CGPoint {
        guard container.width > 0, container.height > 0 else { return .zero }
        let fit = AspectFit.rect(container: container, content: content)
        guard fit.width > 0, fit.height > 0 else { return .zero }
        let scale = Self.clampScale(self.scale)
        let width = fit.width * scale
        let height = fit.height * scale
        let maxX = max(0, (width - container.width) / 2 / container.width)
        let maxY = max(0, (height - container.height) / 2 / container.height)
        return CGPoint(
            x: maxX > 0 ? min(max(offset.x, -maxX), maxX) : 0,
            y: maxY > 0 ? min(max(offset.y, -maxY), maxY) : 0
        )
    }
}
