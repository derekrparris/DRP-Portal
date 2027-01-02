// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// Pure scroll-delta translation shared by touch and pointer scroll paths.
enum ScrollMapping {
    /// Content movement in points for a finger drag of `(dx, dy)` points.
    /// With natural scrolling the content follows the fingers; otherwise it
    /// moves the opposite way.
    static func fingerContentDelta(dx: CGFloat, dy: CGFloat, natural: Bool) -> CGPoint {
        let sign: CGFloat = natural ? 1 : -1
        return CGPoint(x: dx * sign, y: dy * sign)
    }

    /// Content movement in points for a UIKit scroll pan (trackpad two-finger
    /// scroll or mouse wheel) of translation `(dx, dy)`. UIKit has already
    /// applied the system's Natural Scrolling preference: positive `dy`
    /// scrolls up (content moves down), positive `dx` scrolls left (content
    /// moves right).
    static func pointerContentDelta(dx: CGFloat, dy: CGFloat) -> CGPoint {
        CGPoint(x: dx, y: dy)
    }
}

/// Transparent UIKit overlay that turns touch and pointer input into RFB events.
///
/// Finger touch map:
/// - tap: left click; also shows the on-screen keyboard when hidden
/// - double tap: double click
/// - drag: left-button drag
/// - two-finger tap: right click
/// - two-finger drag: scroll the remote page; pans the view while zoomed
/// - pinch: zoom the view in and out (clamped at fit)
/// - rotate: Apple `0x17` Rotate, High Performance only
/// - three-finger tap: Apple `0x17` Look Up, High Performance only
///
/// Mouse / trackpad map:
/// - move (hover): moves the Mac's cursor (unlocked) or relative motion (locked)
/// - left click / drag: left button (never raises the software keyboard)
/// - right click / Control-click: right button; middle click: middle button
/// - wheel / two-finger trackpad scroll: precise or wheel scroll on the Mac
struct RemoteInputView: UIViewRepresentable {
    let model: PortalSessionModel

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeUIView(context: Context) -> RemoteInputUIView {
        let view = RemoteInputUIView()
        view.backgroundColor = .clear
        view.isMultipleTouchEnabled = true
        let c = context.coordinator
        c.view = view
        view.coordinator = c

        let direct = [NSNumber(value: UITouch.TouchType.direct.rawValue)]

        let tap = UITapGestureRecognizer(target: c, action: #selector(Coordinator.handleTap(_:)))
        tap.numberOfTouchesRequired = 1
        tap.allowedTouchTypes = direct
        view.addGestureRecognizer(tap)
        c.tapRecognizer = tap

        let twoTap = UITapGestureRecognizer(target: c, action: #selector(Coordinator.handleTwoFingerTap(_:)))
        twoTap.numberOfTouchesRequired = 2
        twoTap.allowedTouchTypes = direct
        view.addGestureRecognizer(twoTap)

        let drag = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleDrag(_:)))
        drag.minimumNumberOfTouches = 1
        drag.maximumNumberOfTouches = 1
        drag.allowedTouchTypes = direct
        view.addGestureRecognizer(drag)

        let scroll = UIPanGestureRecognizer(target: c, action: #selector(Coordinator.handleTouchScroll(_:)))
        scroll.minimumNumberOfTouches = 2
        scroll.maximumNumberOfTouches = 2
        scroll.allowedTouchTypes = direct
        view.addGestureRecognizer(scroll)

        // Pointer scroll: trackpad two-finger scroll (continuous) and mouse
        // wheel (discrete). `allowedTouchTypes = []` rejects finger drags so
        // only UIEvent.scroll drives these recognizers.
        let continuousScroll = UIPanGestureRecognizer(
            target: c,
            action: #selector(Coordinator.handlePointerScroll(_:))
        )
        continuousScroll.allowedScrollTypesMask = .continuous
        continuousScroll.allowedTouchTypes = []
        continuousScroll.delegate = c
        view.addGestureRecognizer(continuousScroll)
        c.pointerScrollRecognizers.append(continuousScroll)

        let discreteScroll = UIPanGestureRecognizer(
            target: c,
            action: #selector(Coordinator.handlePointerScroll(_:))
        )
        discreteScroll.allowedScrollTypesMask = .discrete
        discreteScroll.allowedTouchTypes = []
        discreteScroll.delegate = c
        view.addGestureRecognizer(discreteScroll)
        c.pointerScrollRecognizers.append(discreteScroll)

        // Hover moves the remote cursor when the pointer is not locked.
        let hover = UIHoverGestureRecognizer(target: c, action: #selector(Coordinator.handleHover(_:)))
        hover.delegate = c
        view.addGestureRecognizer(hover)
        c.hoverRecognizer = hover

        // Hide the iPad's own pointer over the remote picture so only the
        // Mac's cursor shows (and unlocks cleanly when pointer-locked).
        let pointerInteraction = UIPointerInteraction(delegate: c)
        view.addInteraction(pointerInteraction)
        c.pointerInteraction = pointerInteraction

        c.installGesturesIfNeeded(in: view)
        return view
    }

    func updateUIView(_ uiView: RemoteInputUIView, context: Context) {
        context.coordinator.model = model
        context.coordinator.installGesturesIfNeeded(in: uiView)
        model.mouseCapture.start(in: uiView)
        context.coordinator.pointerInteraction?.invalidate()
    }

    static func dismantleUIView(_ uiView: RemoteInputUIView, coordinator: Coordinator) {
        coordinator.teardown()
    }

    @MainActor
    final class Coordinator: NSObject, UIGestureRecognizerDelegate, UIPointerInteractionDelegate {
        var model: PortalSessionModel
        weak var view: UIView?
        weak var tapRecognizer: UITapGestureRecognizer?
        weak var hoverRecognizer: UIHoverGestureRecognizer?
        weak var pointerInteraction: UIPointerInteraction?
        var pointerScrollRecognizers: [UIPanGestureRecognizer] = []

        private var leftDown = false
        private var lastDragPoint: (x: UInt16, y: UInt16)?
        private var lastTapAt: ContinuousClock.Instant?
        private var lastTapPoint: CGPoint = .zero
        private var tapCount: UInt8 = 0
        private var lastScroll: CGPoint = .zero
        private var touchScrollActive = false
        private var lastRotation: CGFloat = 0
        private var pinchStartViewport: Viewport?
        private var pinchInstalled = false
        private var appleGesturesInstalled = false

        private var pointerButtonsDown: UInt8 = 0
        private var activePointerTouches: Set<ObjectIdentifier> = []
        private var lastPointerHover: CGPoint = .zero
        private var hasPointerHover = false

        private var pointerScrollActive = false
        private var pointerScrollDiscrete = false
        private var pointerScrollLocation: CGPoint = .zero

        init(model: PortalSessionModel) { self.model = model }

        func teardown() {
            releasePointerButtons()
            model.mouseCapture.stop()
        }

        func installGesturesIfNeeded(in view: UIView) {
            if !pinchInstalled {
                pinchInstalled = true
                let pinch = UIPinchGestureRecognizer(target: self, action: #selector(handlePinch(_:)))
                pinch.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue)]
                pinch.delegate = self
                view.addGestureRecognizer(pinch)
            }

            guard model.supportsGestures, !appleGesturesInstalled else { return }
            appleGesturesInstalled = true

            let rotate = UIRotationGestureRecognizer(target: self, action: #selector(handleRotate(_:)))
            rotate.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue)]
            rotate.delegate = self
            view.addGestureRecognizer(rotate)

            let threeFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleLookUp(_:)))
            threeFingerTap.numberOfTouchesRequired = 3
            threeFingerTap.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue)]
            view.addGestureRecognizer(threeFingerTap)
        }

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

        private func clampedRemotePoint(_ point: CGPoint) -> (UInt16, UInt16)? {
            guard let view, view.bounds.width > 0, view.bounds.height > 0 else { return nil }
            let fbW = CGFloat(max(model.desktopWidth, 1))
            let fbH = CGFloat(max(model.desktopHeight, 1))
            let shown = model.viewport.contentRect(
                container: view.bounds.size,
                content: CGSize(width: fbW, height: fbH)
            )
            guard shown.width > 0, shown.height > 0 else { return nil }
            let cx = min(max(point.x, shown.minX), shown.maxX - 0.01)
            let cy = min(max(point.y, shown.minY), shown.maxY - 0.01)
            let rx = (cx - shown.minX) / shown.width * fbW
            let ry = (cy - shown.minY) / shown.height * fbH
            return (
                UInt16(min(max(rx, 0), fbW - 1)),
                UInt16(min(max(ry, 0), fbH - 1))
            )
        }

        @objc func handleTap(_ g: UITapGestureRecognizer) {
            let location = g.location(in: view)
            guard let (x, y) = remotePoint(location) else { return }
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
            model.sendPointer(buttons: 0, x: x, y: y)
            model.sendPointerClick(buttons: 1, x: x, y: y, clicks: tapCount)
            model.sendPointerClick(buttons: 0, x: x, y: y, clicks: tapCount)
            let selectedFromOverview = model.noteRemoteTap()
            if Settings.shared.showKeyboardOnTap && !selectedFromOverview {
                model.showSoftwareKeyboard()
            }
        }

        @objc func handleTwoFingerTap(_ g: UITapGestureRecognizer) {
            guard let (x, y) = remotePoint(g.location(in: view)) else { return }
            model.sendClick(buttons: 4, x: x, y: y, clicks: 1)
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

        @objc func handleTouchScroll(_ g: UIPanGestureRecognizer) {
            guard let view else { return }
            switch g.state {
            case .began:
                lastScroll = .zero
                touchScrollActive = true
            case .changed:
                guard touchScrollActive else { return }
                let t = g.translation(in: view)
                let dx = t.x - lastScroll.x
                let dy = t.y - lastScroll.y
                lastScroll = t
                if model.viewport.isZoomed {
                    model.panViewport(by: CGPoint(x: dx, y: dy), container: view.bounds.size)
                    return
                }
                guard let (x, y) = clampedRemotePoint(g.location(in: view)) else { return }
                let content = ScrollMapping.fingerContentDelta(
                    dx: dx,
                    dy: dy,
                    natural: Settings.shared.naturalScrolling
                )
                model.sendScroll(
                    dx: Double(content.x),
                    dy: Double(content.y),
                    x: x,
                    y: y,
                    phase: 2,
                    discrete: false
                )
            case .ended, .cancelled, .failed:
                guard touchScrollActive else { return }
                touchScrollActive = false
                if !model.viewport.isZoomed, let (x, y) = clampedRemotePoint(g.location(in: view)) {
                    let phase: UInt32 = g.state == .ended ? 4 : 8
                    model.sendScroll(dx: 0, dy: 0, x: x, y: y, phase: phase, discrete: false)
                }
            default:
                break
            }
        }

        @objc func handleHover(_ g: UIHoverGestureRecognizer) {
            guard !model.pointerLocked else { return }
            switch g.state {
            case .began, .changed:
                let location = g.location(in: view)
                guard let (x, y) = remotePoint(location) else { return }
                let key = CGPoint(x: Int(x), y: Int(y))
                if hasPointerHover, key == lastPointerHover { return }
                lastPointerHover = key
                hasPointerHover = true
                if pointerButtonsDown != 0 {
                    model.sendPointer(buttons: pointerButtonsDown, x: x, y: y)
                } else {
                    model.sendPointerMove(x: x, y: y)
                }
            default:
                break
            }
        }

        func handlePointerTouches(_ touches: Set<UITouch>, event: UIEvent?, phase: UITouch.Phase) {
            guard !model.pointerLocked else { return }
            switch phase {
            case .began:
                for touch in touches where touch.type == .indirectPointer {
                    activePointerTouches.insert(ObjectIdentifier(touch))
                }
                guard let location = touches.first(where: { $0.type == .indirectPointer })?.location(in: view)
                    ?? touches.first?.location(in: view),
                    let (x, y) = clampedRemotePoint(location) else { return }
                var buttons = Self.rfbButtons(from: event?.buttonMask ?? .primary)
                if buttons == 1, event?.modifierFlags.contains(.control) == true {
                    buttons = 4
                }
                if pointerButtonsDown == 0 {
                    model.sendPointerMove(x: x, y: y)
                }
                pointerButtonsDown |= buttons
                model.sendPointer(buttons: pointerButtonsDown, x: x, y: y)
                model.noteRemoteTap()
                model.mouseCapture.noteUserClickWhileUnlocked()
            case .moved:
                guard pointerButtonsDown != 0,
                      let location = touches.first?.location(in: view),
                      let (x, y) = clampedRemotePoint(location) else { return }
                model.sendPointer(buttons: pointerButtonsDown, x: x, y: y)
            case .ended, .cancelled:
                for touch in touches {
                    activePointerTouches.remove(ObjectIdentifier(touch))
                }
                if activePointerTouches.isEmpty || phase == .cancelled {
                    releasePointerButtons(at: touches.first?.location(in: view))
                }
            default:
                break
            }
        }

        private func releasePointerButtons(at location: CGPoint? = nil) {
            guard pointerButtonsDown != 0 else {
                activePointerTouches.removeAll()
                return
            }
            pointerButtonsDown = 0
            activePointerTouches.removeAll()
            let point = location.flatMap { clampedRemotePoint($0) }
                ?? (UInt16(clamping: model.pointerX), UInt16(clamping: model.pointerY))
            model.sendPointer(buttons: 0, x: point.0, y: point.1)
        }

        static func rfbButtons(from mask: UIEvent.ButtonMask) -> UInt8 {
            var buttons: UInt8 = 0
            if mask.contains(.primary) { buttons |= 1 }
            if mask.contains(.button(3)) { buttons |= 2 }
            if mask.contains(.secondary) { buttons |= 4 }
            return buttons
        }

        @objc func handlePointerScroll(_ g: UIPanGestureRecognizer) {
            guard let view else { return }
            let isDiscrete = g.allowedScrollTypesMask == .discrete
            switch g.state {
            case .began:
                pointerScrollActive = true
                pointerScrollDiscrete = isDiscrete
                pointerScrollLocation = g.location(in: view)
                let t = g.translation(in: view)
                if !isDiscrete, model.viewport.isZoomed {
                    model.panViewport(by: t, container: view.bounds.size)
                } else {
                    sendPointerScrollDelta(t, at: pointerScrollLocation, phase: 1, discrete: isDiscrete)
                }
                g.setTranslation(.zero, in: view)
            case .changed:
                guard pointerScrollActive else { return }
                let t = g.translation(in: view)
                if !pointerScrollDiscrete, model.viewport.isZoomed {
                    model.panViewport(by: t, container: view.bounds.size)
                } else {
                    sendPointerScrollDelta(t, at: pointerScrollLocation, phase: 2, discrete: pointerScrollDiscrete)
                }
                g.setTranslation(.zero, in: view)
            case .ended, .cancelled, .failed:
                guard pointerScrollActive else { return }
                pointerScrollActive = false
                if !pointerScrollDiscrete, !model.viewport.isZoomed {
                    let (x, y) = scrollTargetPoint(at: pointerScrollLocation)
                    let phase: UInt32 = g.state == .ended ? 4 : 8
                    model.sendScroll(dx: 0, dy: 0, x: x, y: y, phase: phase, discrete: false)
                }
                g.setTranslation(.zero, in: view)
            default:
                break
            }
        }

        private func scrollTargetPoint(at location: CGPoint) -> (UInt16, UInt16) {
            if hasPointerHover || model.pointerLocked,
               model.pointerX >= 0, model.pointerY >= 0,
               model.pointerX < max(model.desktopWidth, 1),
               model.pointerY < max(model.desktopHeight, 1) {
                return (UInt16(clamping: model.pointerX), UInt16(clamping: model.pointerY))
            }
            return clampedRemotePoint(location) ?? (0, 0)
        }

        private func sendPointerScrollDelta(_ t: CGPoint, at location: CGPoint, phase: UInt32, discrete: Bool) {
            let (x, y) = scrollTargetPoint(at: location)
            if discrete {
                // A discrete wheel reports one event per detent (or burst);
                // send one notch per non-zero delta in that direction so a
                // single click never turns into a runaway scroll.
                let notchesY: CGFloat = t.y > 0 ? 1 : (t.y < 0 ? -1 : 0)
                let notchesX: CGFloat = t.x > 0 ? 1 : (t.x < 0 ? -1 : 0)
                guard notchesX != 0 || notchesY != 0 else { return }
                model.sendScroll(
                    dx: Double(notchesX),
                    dy: Double(notchesY),
                    x: x,
                    y: y,
                    phase: 0,
                    discrete: true
                )
            } else {
                let content = ScrollMapping.pointerContentDelta(dx: t.x, dy: t.y)
                guard content.x != 0 || content.y != 0 || phase != 2 else { return }
                model.sendScroll(
                    dx: Double(content.x),
                    dy: Double(content.y),
                    x: x,
                    y: y,
                    phase: phase,
                    discrete: false
                )
            }
        }


        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            [gestureRecognizer, otherGestureRecognizer].allSatisfy {
                $0 is UIPinchGestureRecognizer || $0 is UIRotationGestureRecognizer
            }
        }

        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldReceive event: UIEvent
        ) -> Bool {
            switch event.type {
            case .scroll:
                return pointerScrollRecognizers.contains { $0 === gestureRecognizer }
            case .hover:
                return gestureRecognizer === hoverRecognizer
            case .transform:
                return gestureRecognizer is UIPinchGestureRecognizer
                    || gestureRecognizer is UIRotationGestureRecognizer
            default:
                if pointerScrollRecognizers.contains(where: { $0 === gestureRecognizer }) {
                    return false
                }
                return true
            }
        }

        func pointerInteraction(
            _ interaction: UIPointerInteraction,
            styleFor region: UIPointerRegion
        ) -> UIPointerStyle? {
            model.phase == .streaming ? .hidden() : nil
        }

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
            // Trackpad pinches arrive as transform events with 0 touches.
            let anchor = g.numberOfTouches > 0
                ? g.location(in: view)
                : CGPoint(x: view.bounds.midX, y: view.bounds.midY)
            model.zoomViewport(
                from: pinchStartViewport,
                by: g.scale,
                anchor: anchor,
                container: view.bounds.size
            )
        }

        @objc func handleRotate(_ g: UIRotationGestureRecognizer) {
            guard let view, model.supportsGestures,
                  let phase = GestureMapping.phase(for: g.state) else { return }
            let location = g.numberOfTouches > 0
                ? g.location(in: view)
                : CGPoint(x: view.bounds.midX, y: view.bounds.midY)
            guard let (x, y) = remotePoint(location) else { return }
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

        @objc func handleLookUp(_ g: UITapGestureRecognizer) {
            guard model.supportsGestures,
                  let (x, y) = remotePoint(g.location(in: view)) else { return }
            model.sendLookUp(x: x, y: y)
        }
    }
}

final class RemoteInputUIView: UIView {
    weak var coordinator: RemoteInputView.Coordinator?

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil, let coordinator {
            coordinator.model.mouseCapture.start(in: self)
        } else if window == nil {
            coordinator?.teardown()
        }
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        let indirect = touches.filter { $0.type == .indirectPointer }
        if !indirect.isEmpty {
            coordinator?.handlePointerTouches(indirect, event: event, phase: .began)
        }
        let rest = touches.filter { $0.type != .indirectPointer }
        if !rest.isEmpty {
            super.touchesBegan(rest, with: event)
        }
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        let indirect = touches.filter { $0.type == .indirectPointer }
        if !indirect.isEmpty {
            coordinator?.handlePointerTouches(indirect, event: event, phase: .moved)
        }
        let rest = touches.filter { $0.type != .indirectPointer }
        if !rest.isEmpty {
            super.touchesMoved(rest, with: event)
        }
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        let indirect = touches.filter { $0.type == .indirectPointer }
        if !indirect.isEmpty {
            coordinator?.handlePointerTouches(indirect, event: event, phase: .ended)
        }
        let rest = touches.filter { $0.type != .indirectPointer }
        if !rest.isEmpty {
            super.touchesEnded(rest, with: event)
        }
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        let indirect = touches.filter { $0.type == .indirectPointer }
        if !indirect.isEmpty {
            coordinator?.handlePointerTouches(indirect, event: event, phase: .cancelled)
        }
        let rest = touches.filter { $0.type != .indirectPointer }
        if !rest.isEmpty {
            super.touchesCancelled(rest, with: event)
        }
    }
}
