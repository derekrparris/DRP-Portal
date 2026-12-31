// SPDX-License-Identifier: Apache-2.0
import CoreGraphics

/// Maps a remote framebuffer into an aspect-fit viewport.
enum AspectFit {
    /// The rectangle (in container coordinates) where content of `contentSize`
    /// is drawn inside `container`, centered and preserving aspect ratio.
    static func rect(container: CGSize, content: CGSize) -> CGRect {
        guard container.width > 0, container.height > 0,
              content.width > 0, content.height > 0 else { return .zero }
        let scale = min(container.width / content.width, container.height / content.height)
        let drawn = CGSize(width: content.width * scale, height: content.height * scale)
        return CGRect(
            x: (container.width - drawn.width) / 2,
            y: (container.height - drawn.height) / 2,
            width: drawn.width,
            height: drawn.height
        )
    }

    /// Any rectangle in container coordinates as a Metal clip-space rect
    /// `(left, bottom, right, top)`, matching the cursor vertex shader's
    /// `rect` convention.
    static func clipRect(rect: CGRect, container: CGSize) -> SIMD4<Float> {
        guard container.width > 0, container.height > 0, !rect.isEmpty else {
            return SIMD4<Float>(-1, -1, 1, 1)
        }
        let left = Float(rect.minX / container.width * 2 - 1)
        let right = Float(rect.maxX / container.width * 2 - 1)
        let top = Float(1 - rect.minY / container.height * 2)
        let bottom = Float(1 - rect.maxY / container.height * 2)
        return SIMD4<Float>(left, bottom, right, top)
    }

    /// The aspect-fit rectangle as a Metal clip-space rect `(left, bottom,
    /// right, top)`, matching the cursor vertex shader's `rect` convention.
    static func clipRect(container: CGSize, content: CGSize) -> SIMD4<Float> {
        clipRect(rect: rect(container: container, content: content), container: container)
    }
}
