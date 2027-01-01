// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// Transparent UIKit overlay that turns touch gestures into RFB pointer events.
///
/// Gesture map:
/// - tap: left click; also shows the on-screen keyboard when hidden
/// - double tap: double click
/// - drag: left-button drag
/// - two-finger tap: right click
/// - two-finger drag: scroll wheel; pans the view while zoomed
/// - long press then drag: click-and-drag (same as drag, but starts after hold)
/// - pinch: zoom the view in and out (clamped at fit)
/// - rotate: Apple `0x17` Rotate, High Performance only
/// - three-finger tap: Apple `0x17` Look Up, High Performance only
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

        let drag = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleDrag(_:)))
        drag.minimumNumberOfTouches = 1
        drag.maximumNumberOfTouches = 1
        view.addGestureRecognizer(drag)

        let scroll = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleScroll(_:)))
        scroll.minimumNumberOfTouches = 2
        scroll.maximumNumberOfTouches = 2
        view.addGestureRecognizer(scroll)

        c.installGesturesIfNeeded(in: view)
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.model = model
        context.coordinator.installGesturesIfNeeded(in: uiView)
    }

    @MainActor
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var model: PortalSessionModel
        weak var view: UIView?
        private var leftDown = false
        private var lastDragPoint: (x: UInt16, y: UInt16)?
        private var lastTapAt: ContinuousClock.Instant?
        private var lastTapPoint: CGPoint = .zero
        private var tapCount: UInt8 = 0
        private var lastScroll: CGPoint = .zero
        private var lastRotation: CGFloat = 0
        private var pinchStartViewport: Viewport?
        private var pinchInstalled = false
        private var appleGesturesInstalled = false

        init(model: PortalSessionModel) { self.model = model }

        /// Pinch is always installed: it zooms the local view. Rotate and Look
        /// Up are Apple `0x17` gestures and are added once the session reports
        /// support, so plain RFB sessions cannot mistake a two-finger motion
        /// for them.
        func installGesturesIfNeeded(in view: UIView) {
            if !pinchInstalled {
                pinchInstalled = true
                let pinch = UIPinchGestureRecognizer(target: self, action: #selector(handlePinch(_:)))
                pinch.delegate = self
                view.addGestureRecognizer(pinch)
            }

            guard model.supportsGestures, !appleGesturesInstalled else { return }
            appleGesturesInstalled = true

            let rotate = UIRotationGestureRecognizer(target: self, action: #selector(handleRotate(_:)))
            rotate.delegate = self
            view.addGestureRecognizer(rotate)

            let threeFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleLookUp(_:)))
            threeFingerTap.numberOfTouchesRequired = 3
            view.addGestureRecognizer(threeFingerTap)
        }

        /// Map a point in view coordinates to framebuffer coordinates, honoring
        /// the aspect-fit + zoom/pan transform the renderer applies.
        private func remotePoint(_ point: CGPoint) -> (UInt16, UInt16)? {
            guard let view, view.bounds.width > 0, view.bounds.height > 0 else { return nil }
            let fbW = CGFloat(max(model.desktopWidth, 1))
            let fbH = CGFloat(max(model.desktopHeight, 1))
            let shown = model.viewport.contentRect(
                container: view.bounds.size,
                content: CGSize(width: fbW, height: fbH)
            )
            guard shown.width > 0, shown.height > 0 else { return nil }
            let rx = (point.x - shown.minX) / shown.width * fbW
            let ry = (point.y - shown.minY) / shown.height * fbH
            guard rx >= 0, ry >= 0, rx < fbW, ry < fbH else { return nil }
            return (UInt16(rx), UInt16(ry))
        }

        @objc func handleTap(_ g: UITapGestureRecognizer) {
            let location = g.location(in: view)
            guard let (x, y) = remotePoint(location) else { return }
            // Send every tap immediately instead of waiting for a double-tap
            // recognizer to fail (which delayed and merged quick clicks).
            // Consecutive taps become click count 2..7 for High Performance;
            // standard RFB just receives separate clicks.
            let now = ContinuousClock.now
            if let lastTapAt,
               now - lastTapAt < .milliseconds(350),
               abs(location.x - lastTapPoint.x) < 24,
               abs(location.y - lastTapPoint.y) < 24
            {
                tapCount = min(tapCount &+ 1, 7)
            } else {
                tapCount = 1
            }
            lastTapAt = now
            lastTapPoint = location
            model.sendPointerClick(buttons: 1, x: x, y: y, clicks: tapCount)
            model.sendPointerClick(buttons: 0, x: x, y: y, clicks: tapCount)
            let selectedFromOverview = model.noteRemoteTap()
            // The protocol does not report remote text focus, so a left click is
            // the signal to bring the on-screen keyboard up when it is hidden.
            // Choosing a window in App Exposé should not raise the keyboard.
            if Settings.shared.showKeyboardOnTap && !selectedFromOverview {
                model.showSoftwareKeyboard()
            }
        }

        @objc func handleTwoFingerTap(_ g: UITapGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            model.sendPointerClick(buttons: 4, x: x, y: y, clicks: 1) // right button
            model.sendPointerClick(buttons: 0, x: x, y: y, clicks: 1)
            model.noteRemoteTap()
        }

        @objc func handleDrag(_ g: UIPanGestureRecognizer) {
            let point = remotePoint(g.location(in: view))
            switch g.state {
            case .began:
                guard let (x, y) = point else { return }
                leftDown = true
                lastDragPoint = (x, y)
                model.sendPointer(buttons: 1, x: x, y: y)
                model.noteRemoteTap()
            case .changed:
                guard let (x, y) = point else { return }
                lastDragPoint = (x, y)
                model.sendPointer(buttons: leftDown ? 1 : 0, x: x, y: y)
            case .ended, .cancelled, .failed:
                guard leftDown || point != nil else { return }
                let release = point ?? lastDragPoint ?? (0, 0)
                leftDown = false
                lastDragPoint = nil
                model.sendPointer(buttons: 0, x: release.0, y: release.1)
            default:
                break
            }
        }

        @objc func handleScroll(_ g: UIPanGestureRecognizer) {
            guard let view else { return }
            switch g.state {
            case .began:
                lastScroll = .zero
            case .changed:
                let t = g.translation(in: view)
                let dx = t.x - lastScroll.x
                let dy = t.y - lastScroll.y
                lastScroll = t
                // While zoomed, two fingers move the picture instead of
                // sending wheel events to the Mac.
                if model.viewport.isZoomed {
                    model.panViewport(by: CGPoint(x: dx, y: dy), container: view.bounds.size)
                    return
                }
                guard let (x, y) = remotePoint(g.location(in: view)) else { return }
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

        /// Pinch and rotate are one two-finger motion; let both report.
        /// Scrolling stays exclusive so a plain two-finger drag is not
        /// misread as a tiny pinch.
        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            [gestureRecognizer, otherGestureRecognizer].allSatisfy {
                $0 is UIPinchGestureRecognizer || $0 is UIRotationGestureRecognizer
            }
        }

        /// Pinch zooms the local view around the pinch point, clamped to
        /// 1×–12×; no gesture event goes to the Mac.
        @objc func handlePinch(_ g: UIPinchGestureRecognizer) {
            guard let view else { return }
            switch g.state {
            case .began:
                pinchStartViewport = model.viewport
            case .changed:
                applyPinch(g, in: view)
            case .ended:
                applyPinch(g, in: view)
                pinchStartViewport = nil
            case .cancelled, .failed:
                if let pinchStartViewport { model.viewport = pinchStartViewport }
                pinchStartViewport = nil
            default:
                break
            }
        }

        private func applyPinch(_ g: UIPinchGestureRecognizer, in view: UIView) {
            guard let pinchStartViewport else { return }
            model.zoomViewport(
                from: pinchStartViewport,
                by: g.scale,
                anchor: g.location(in: view),
                container: view.bounds.size
            )
        }

        /// Rotate → Apple `0x17` Rotate (kind 5).
        @objc func handleRotate(_ g: UIRotationGestureRecognizer) {
            guard model.supportsGestures,
                  let phase = GestureMapping.phase(for: g.state),
                  let (x, y) = remotePoint(g.location(in: view)) else { return }
            let delta = g.state == .began ? 0 : g.rotation - lastRotation
            switch g.state {
            case .ended, .cancelled, .failed:
                lastRotation = 0
            default:
                lastRotation = g.rotation
            }
            let degrees = GestureMapping.counterClockwiseDegrees(fromRadians: delta)
            model.sendRotate(degrees: degrees, x: x, y: y, phase: phase, mask: GestureMapping.defaultMask)
        }

        /// Three-finger tap → Apple `0x17` Look Up (kind 7).
        @objc func handleLookUp(_ g: UITapGestureRecognizer) {
            guard model.supportsGestures,
                  let (x, y) = remotePoint(g.location(in: view)) else { return }
            model.sendLookUp(x: x, y: y)
        }
    }
}
