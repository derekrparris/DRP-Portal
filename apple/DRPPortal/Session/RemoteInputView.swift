// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// Transparent UIKit overlay that turns touch gestures into RFB pointer events.
///
/// Gesture map:
/// - tap: left click
/// - drag: left-button drag
/// - two-finger tap: right click
/// - two-finger drag: scroll wheel
/// - long press then drag: click-and-drag (same as drag, but starts after hold)
struct RemoteInputView: UIViewRepresentable {
    let model: PortalSessionModel

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.backgroundColor = .clear
        view.isMultipleTouchEnabled = true
        let c = context.coordinator
        c.view = view

        let tap = UITapGestureRecognizer(target: c, action: #selector(Coordinator.handleTap(_:)))
        tap.numberOfTouchesRequired = 1
        view.addGestureRecognizer(tap)

        let twoTap = UITapGestureRecognizer(target: c, action: #selector(Coordinator.handleTwoFingerTap(_:)))
        twoTap.numberOfTouchesRequired = 2
        view.addGestureRecognizer(twoTap)

        // Double tap = double click (click count 2 in the Apple input event).
        let doubleTap = UITapGestureRecognizer(target: c, action: #selector(Coordinator.handleTap(_:)))
        doubleTap.numberOfTapsRequired = 2
        doubleTap.numberOfTouchesRequired = 1
        view.addGestureRecognizer(doubleTap)
        tap.require(toFail: doubleTap)

        let drag = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleDrag(_:)))
        drag.minimumNumberOfTouches = 1
        drag.maximumNumberOfTouches = 1
        view.addGestureRecognizer(drag)

        let scroll = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleScroll(_:)))
        scroll.minimumNumberOfTouches = 2
        scroll.maximumNumberOfTouches = 2
        view.addGestureRecognizer(scroll)

        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.model = model
    }

    @MainActor
    final class Coordinator: NSObject {
        var model: PortalSessionModel
        weak var view: UIView?
        private var leftDown = false
        private var lastScroll: CGPoint = .zero

        init(model: PortalSessionModel) { self.model = model }

        /// Map a point in view coordinates to framebuffer coordinates, honoring
        /// the aspect-fit transform the renderer applies.
        private func remotePoint(_ point: CGPoint) -> (UInt16, UInt16)? {
            guard let view, view.bounds.width > 0, view.bounds.height > 0 else { return nil }
            let fbW = CGFloat(max(model.desktopWidth, 1))
            let fbH = CGFloat(max(model.desktopHeight, 1))
            let scale = min(view.bounds.width / fbW, view.bounds.height / fbH)
            let drawnW = fbW * scale
            let drawnH = fbH * scale
            let originX = (view.bounds.width - drawnW) / 2
            let originY = (view.bounds.height - drawnH) / 2
            let rx = (point.x - originX) / scale
            let ry = (point.y - originY) / scale
            guard rx >= 0, ry >= 0, rx < fbW, ry < fbH else { return nil }
            return (UInt16(rx), UInt16(ry))
        }

        @objc func handleTap(_ g: UITapGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            let clicks = UInt8(min(max(g.numberOfTapsRequired, 1), 7))
            model.sendPointerClick(buttons: 1, x: x, y: y, clicks: clicks)
            model.sendPointerClick(buttons: 0, x: x, y: y, clicks: clicks)
        }

        @objc func handleTwoFingerTap(_ g: UITapGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            model.sendPointerClick(buttons: 4, x: x, y: y, clicks: 1) // right button
            model.sendPointerClick(buttons: 0, x: x, y: y, clicks: 1)
        }

        @objc func handleDrag(_ g: UIPanGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            switch g.state {
            case .began:
                leftDown = true
                model.sendPointer(buttons: 1, x: x, y: y)
            case .changed:
                model.sendPointer(buttons: leftDown ? 1 : 0, x: x, y: y)
            case .ended, .cancelled, .failed:
                leftDown = false
                model.sendPointer(buttons: 0, x: x, y: y)
            default:
                break
            }
        }

        @objc func handleScroll(_ g: UIPanGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            switch g.state {
            case .began:
                lastScroll = .zero
            case .changed:
                let t = g.translation(in: view)
                let dx = t.x - lastScroll.x
                let dy = t.y - lastScroll.y
                lastScroll = t
                // One wheel notch per ~12 points of travel. Natural scrolling
                // (the default) moves the content with the fingers, so a
                // downward drag scrolls the Mac's content down — the wheel
                // button is the opposite of the drag direction.
                let natural = Settings.shared.naturalScrolling
                let stepsY = Int(dy / 12) * (natural ? 1 : -1)
                let stepsX = Int(dx / 12) * (natural ? 1 : -1)
                for _ in 0..<abs(stepsY) {
                    let button: UInt8 = stepsY > 0 ? 16 : 8 // wheel down / up
                    model.sendPointer(buttons: button, x: x, y: y)
                    model.sendPointer(buttons: 0, x: x, y: y)
                }
                for _ in 0..<abs(stepsX) {
                    let button: UInt8 = stepsX > 0 ? 64 : 32 // wheel right / left
                    model.sendPointer(buttons: button, x: x, y: y)
                    model.sendPointer(buttons: 0, x: x, y: y)
                }
            default:
                break
            }
        }
    }
}
