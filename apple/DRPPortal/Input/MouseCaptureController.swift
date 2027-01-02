// SPDX-License-Identifier: Apache-2.0
import GameController
import ObjectiveC
import UIKit

/// Pure math for turning relative mouse deltas into remote framebuffer motion.
///
/// `GCMouse` reports raw, unaccelerated HID counts with `deltaY` positive up;
/// callers pass screen-space deltas (`dy` positive down). Deltas are scaled
/// through the displayed viewport so cursor speed on the iPad screen does not
/// depend on the Mac's resolution or the local zoom level, with a modest gain
/// and speed boost so large Mac desktops are easy to cross.
enum RelativeMouseMapping {
    static let baseGain: CGFloat = 1.5

    static func gain(forSpeed speed: CGFloat) -> CGFloat {
        baseGain + min(max(speed, 0), 40) * 0.04
    }

    /// Advance a cursor position by a relative screen-point delta, returning
    /// the new clamped framebuffer position and the integer step to send.
    static func advance(
        position: CGPoint,
        delta: CGPoint,
        remainder: inout CGPoint,
        container: CGSize,
        content: CGSize,
        viewport: Viewport
    ) -> (position: CGPoint, step: CGPoint) {
        guard container.width > 0, container.height > 0,
              content.width > 0, content.height > 0 else {
            return (position, .zero)
        }
        let shown = viewport.contentRect(container: container, content: content)
        guard shown.width > 0, shown.height > 0 else { return (position, .zero) }

        let speed = hypot(delta.x, delta.y)
        let scale = gain(forSpeed: speed)
        let fx = delta.x * scale * (content.width / shown.width) + remainder.x
        let fy = delta.y * scale * (content.height / shown.height) + remainder.y
        let ix = fx.rounded(.towardZero)
        let iy = fy.rounded(.towardZero)
        remainder = CGPoint(x: fx - ix, y: fy - iy)

        let maxX = max(0, content.width - 1)
        let maxY = max(0, content.height - 1)
        let next = CGPoint(
            x: min(max(position.x + ix, 0), maxX),
            y: min(max(position.y + iy, 0), maxY)
        )
        return (next, CGPoint(x: next.x - position.x, y: next.y - position.y))
    }
}

/// View controller the window's root delegates `childViewControllerForPointerLock`
/// to while a session screen is installed. iPadOS only consults the root view
/// controller (or the child it names), and SwiftUI's hosting controller never
/// names a child — so the installer below gives the root a child that answers
/// `prefersPointerLocked` for us.
@MainActor
private final class PointerLockAnchorViewController: UIViewController {
    var prefersLocked = false {
        didSet {
            guard prefersLocked != oldValue else { return }
            setNeedsUpdateOfPrefersPointerLocked()
        }
    }

    override var prefersPointerLocked: Bool { prefersLocked }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.isHidden = true
        view.isUserInteractionEnabled = false
    }
}

@MainActor
private final class PointerLockRootInstaller {
    private static var subclasses: [ObjectIdentifier: AnyClass] = [:]
    fileprivate static var anchorKey: UInt8 = 0

    private weak var root: UIViewController?
    private var originalClass: AnyClass?

    func install(on root: UIViewController, anchor: PointerLockAnchorViewController) {
        if self.root === root {
            objc_setAssociatedObject(root, &Self.anchorKey, anchor, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
            return
        }
        uninstall()
        self.root = root
        let original: AnyClass = type(of: root)
        self.originalClass = original
        let cls: AnyClass = Self.subclass(of: original)
        object_setClass(root, cls)
        objc_setAssociatedObject(root, &Self.anchorKey, anchor, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
    }

    func uninstall() {
        if let root {
            objc_setAssociatedObject(root, &Self.anchorKey, nil, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
            if let originalClass, object_getClass(root) != originalClass {
                object_setClass(root, originalClass)
            }
        }
        self.root = nil
        self.originalClass = nil
    }

    private static func subclass(of base: AnyClass) -> AnyClass {
        let key = ObjectIdentifier(base)
        if let cached = subclasses[key] { return cached }
        let name = "DRPPortalPointerLockRoot_\(String(describing: base))"
        let cls: AnyClass
        if let existing = NSClassFromString(name) {
            cls = existing
        } else {
            let allocated: AnyClass = objc_allocateClassPair(base, name, 0)!
            let selector = #selector(getter: UIViewController.childViewControllerForPointerLock)
            let block: @convention(block) (UIViewController) -> UIViewController? = { vc in
                MainActor.assumeIsolated {
                    objc_getAssociatedObject(vc, &PointerLockRootInstaller.anchorKey) as? UIViewController
                }
            }
            let imp = imp_implementationWithBlock(block)
            let method = class_getInstanceMethod(UIViewController.self, selector)!
            class_addMethod(allocated, selector, imp, method_getTypeEncoding(method))
            objc_registerClassPair(allocated)
            cls = allocated
        }
        subclasses[key] = cls
        return cls
    }
}

/// Owns pointer-lock state and `GCMouse` handlers for one live session.
///
/// While locked (and only while locked), `GCMouse` relative deltas and button
/// transitions drive the Mac's cursor; UIKit's indirect-pointer touches are
/// ignored so nothing is sent twice. Scroll always comes from UIKit's scroll
/// pan recognizers, locked or not, because UIKit applies Natural Scrolling.
@MainActor
final class MouseCaptureController {
    private weak var model: PortalSessionModel?
    private weak var hostView: UIView?
    private let installer = PointerLockRootInstaller()
    private let anchor = PointerLockAnchorViewController()

    /// Whether the user wants pointer lock (toolbar toggle / Settings).
    var captureEnabled = Settings.shared.captureMousePointer {
        didSet { refreshLockRequest() }
    }

    /// True while the system actually holds the pointer lock.
    private(set) var isLocked = false {
        didSet {
            guard isLocked != oldValue else { return }
            model?.pointerLocked = isLocked
            if !isLocked {
                releaseHeldButtons()
            }
        }
    }

    /// True when a `GCMouse` device is currently attached.
    private(set) var hasMouse = false {
        didSet {
            guard hasMouse != oldValue else { return }
            model?.hasHardwareMouse = hasMouse
            refreshLockRequest()
        }
    }

    private var mice: [GCMouse] = []
    private var heldButtons: UInt8 = 0
    private var remainder = CGPoint.zero
    private var observers: [NSObjectProtocol] = []
    private var installed = false
    private var edgeInFlight = false
    private var lastDropReask: TimeInterval = -.infinity

    init(model: PortalSessionModel) {
        self.model = model
    }

    func start(in view: UIView) {
        if installed {
            updateHostView(view)
            return
        }
        hostView = view
        captureEnabled = Settings.shared.captureMousePointer
        installed = true

        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            .GCMouseDidConnect,
            .GCMouseDidDisconnect,
            .GCMouseDidBecomeCurrent,
        ]
        for name in names {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.miceChanged()
                }
            })
        }
        observers.append(center.addObserver(
            forName: UIPointerLockState.didChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.syncLockState() }
        })
        observers.append(center.addObserver(
            forName: UIScene.didActivateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshLockRequest() }
        })
        observers.append(center.addObserver(
            forName: UIScene.willDeactivateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.releaseHeldButtons() }
        })

        attachExistingMice()
        installAnchorIfNeeded()
        refreshLockRequest()
    }

    func stop() {
        guard installed else { return }
        installed = false
        isLocked = false
        releaseHeldButtons()
        detachAllMice()
        for observer in observers {
            NotificationCenter.default.removeObserver(observer)
        }
        observers.removeAll()

        anchor.prefersLocked = false
        anchor.setNeedsUpdateOfPrefersPointerLocked()
        if let root = anchor.parent {
            root.setNeedsUpdateOfPrefersPointerLocked()
        }
        installer.uninstall()
        if anchor.parent != nil {
            anchor.willMove(toParent: nil)
            anchor.view.removeFromSuperview()
            anchor.removeFromParent()
        }
        model?.pointerLocked = false
    }

    /// Re-evaluate window/scene attachment (called from `updateUIView`).
    func updateHostView(_ view: UIView) {
        guard installed else { return }
        if hostView !== view {
            hostView = view
        }
        installAnchorIfNeeded()
        refreshLockRequest()
    }

    func toggleCapture() {
        captureEnabled.toggle()
        if captureEnabled {
            // A deliberate toggle is a user gesture: re-ask immediately.
            edgeInFlight = false
            refreshLockRequest(forceEdge: true)
        }
    }

    func releaseCapture() {
        guard captureEnabled else { return }
        captureEnabled = false
    }

    /// A click on the remote screen while capture is enabled but the system
    /// has not granted (or dropped) the lock: ask again on the user gesture.
    func noteUserClickWhileUnlocked() {
        guard captureEnabled, hasMouse, !isLocked else { return }
        refreshLockRequest(forceEdge: true)
    }

    private func installAnchorIfNeeded() {
        guard let root = hostView?.window?.rootViewController else { return }
        if anchor.parent !== root {
            if anchor.parent != nil {
                anchor.willMove(toParent: nil)
                anchor.view.removeFromSuperview()
                anchor.removeFromParent()
            }
            root.addChild(anchor)
            root.view.addSubview(anchor.view)
            anchor.didMove(toParent: root)
        }
        installer.install(on: root, anchor: anchor)
    }

    private func refreshLockRequest(forceEdge: Bool = false) {
        guard installed else { return }
        installAnchorIfNeeded()
        let scene = hostView?.window?.windowScene
        let sceneActive = scene?.activationState == .foregroundActive
        let wants = captureEnabled && hasMouse && sceneActive && model?.phase == .streaming

        if !wants {
            edgeInFlight = false
            anchor.prefersLocked = false
            anchor.setNeedsUpdateOfPrefersPointerLocked()
            hostView?.window?.rootViewController?.setNeedsUpdateOfPrefersPointerLocked()
            return
        }

        let granted = scene?.pointerLockState?.isLocked == true
        if granted {
            edgeInFlight = false
            anchor.prefersLocked = true
            anchor.setNeedsUpdateOfPrefersPointerLocked()
            return
        }

        // SpringBoard grants the lock on a false -> true edge of
        // `prefersPointerLocked`. Hold false briefly, then flip true.
        guard !edgeInFlight else { return }
        edgeInFlight = true
        anchor.prefersLocked = false
        anchor.setNeedsUpdateOfPrefersPointerLocked()
        hostView?.window?.rootViewController?.setNeedsUpdateOfPrefersPointerLocked()
        let delay: TimeInterval = forceEdge ? 0.05 : 0.06
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, self.installed else { return }
            self.edgeInFlight = false
            guard self.captureEnabled, self.hasMouse,
                  self.hostView?.window?.windowScene?.activationState == .foregroundActive,
                  self.model?.phase == .streaming else { return }
            self.anchor.prefersLocked = true
            self.anchor.setNeedsUpdateOfPrefersPointerLocked()
            self.hostView?.window?.rootViewController?.setNeedsUpdateOfPrefersPointerLocked()
        }
    }

    private func syncLockState() {
        guard installed else { return }
        let locked = hostView?.window?.windowScene?.pointerLockState?.isLocked == true
        isLocked = locked
        if !locked, captureEnabled, hasMouse {
            // System dropped the lock (e.g. Stage Manager, Control Center).
            // Re-ask at most once a second so a refused lock never loops.
            let now = Date().timeIntervalSince1970
            if now - lastDropReask >= 1.0 {
                lastDropReask = now
                refreshLockRequest()
            }
        }
    }

    private func miceChanged() {
        // Reconcile against `GCMouse.mice()` (the departing mouse may still be
        // listed in its own disconnect notification, so filter by identity).
        let current = GCMouse.mice()
        for mouse in mice where !current.contains(where: { $0 === mouse }) {
            detachMouse(mouse)
        }
        attachExistingMice()
        hasMouse = !mice.isEmpty
    }

    private func attachExistingMice() {
        for mouse in GCMouse.mice() {
            attach(mouse)
        }
        hasMouse = !mice.isEmpty
    }

    private func attach(_ mouse: GCMouse) {
        guard !mice.contains(where: { $0 === mouse }), let input = mouse.mouseInput else { return }
        mice.append(mouse)
        input.mouseMovedHandler = { [weak self] _, dx, dy in
            MainActor.assumeIsolated {
                self?.handleRelativeMove(dx: dx, dy: dy)
            }
        }
        input.leftButton.pressedChangedHandler = { [weak self] _, _, pressed in
            MainActor.assumeIsolated {
                self?.handleButton(1, down: pressed)
            }
        }
        input.rightButton?.pressedChangedHandler = { [weak self] _, _, pressed in
            MainActor.assumeIsolated {
                self?.handleButton(4, down: pressed)
            }
        }
        input.middleButton?.pressedChangedHandler = { [weak self] _, _, pressed in
            MainActor.assumeIsolated {
                self?.handleButton(2, down: pressed)
            }
        }
    }

    private func detachMouse(_ mouse: GCMouse) {
        guard let index = mice.firstIndex(where: { $0 === mouse }) else { return }
        if let input = mouse.mouseInput {
            input.mouseMovedHandler = nil
            input.leftButton.pressedChangedHandler = nil
            input.rightButton?.pressedChangedHandler = nil
            input.middleButton?.pressedChangedHandler = nil
        }
        mice.remove(at: index)
    }

    private func detachAllMice() {
        for mouse in mice {
            if let input = mouse.mouseInput {
                input.mouseMovedHandler = nil
                input.leftButton.pressedChangedHandler = nil
                input.rightButton?.pressedChangedHandler = nil
                input.middleButton?.pressedChangedHandler = nil
            }
        }
        mice.removeAll()
    }

    private func handleRelativeMove(dx: Float, dy: Float) {
        guard isLocked, let model, let view = hostView else { return }
        // GameController deltaY is positive up; screen coordinates are down.
        let delta = CGPoint(x: CGFloat(dx), y: -CGFloat(dy))
        let content = model.contentSize
        let (next, step) = RelativeMouseMapping.advance(
            position: CGPoint(x: model.pointerX, y: model.pointerY),
            delta: delta,
            remainder: &remainder,
            container: view.bounds.size,
            content: content,
            viewport: model.viewport
        )
        guard step.x != 0 || step.y != 0 else { return }
        model.sendPointer(
            buttons: heldButtons,
            x: UInt16(clamping: Int(next.x)),
            y: UInt16(clamping: Int(next.y))
        )
    }

    private func handleButton(_ button: UInt8, down: Bool) {
        guard isLocked, let model else { return }
        let previous = heldButtons
        if down {
            heldButtons |= button
        } else {
            heldButtons &= ~button
        }
        guard heldButtons != previous else { return }
        let x = UInt16(clamping: model.pointerX)
        let y = UInt16(clamping: model.pointerY)
        if down, previous == 0 {
            // Sync position before pressing so the click lands where the
            // cursor is drawn, then press with click count 1.
            model.sendPointer(buttons: 0, x: x, y: y)
            model.sendPointerClick(buttons: heldButtons, x: x, y: y, clicks: 1)
        } else {
            model.sendPointer(buttons: heldButtons, x: x, y: y)
        }
        model.noteRemoteTap()
    }

    private func releaseHeldButtons() {
        guard heldButtons != 0, let model else {
            heldButtons = 0
            return
        }
        heldButtons = 0
        let x = UInt16(clamping: model.pointerX)
        let y = UInt16(clamping: model.pointerY)
        model.sendPointer(buttons: 0, x: x, y: y)
    }
}
