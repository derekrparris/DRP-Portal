// SPDX-License-Identifier: Apache-2.0
import CoreGraphics
import CoreVideo
import DRPFFI
import Foundation
import Observation
import OSLog

/// Observable bridge between SwiftUI and the Rust `PortalSession`.
@MainActor
@Observable
final class PortalSessionModel {
    private static let log = Logger(subsystem: "com.drp.portal", category: "session")
    enum Phase: Equatable {
        case idle
        case connecting
        case streaming
        case failed(String)
        case closed
    }

    private(set) var phase: Phase = .idle
    private(set) var desktopName: String = ""
    private(set) var desktopWidth: Int = 0
    private(set) var desktopHeight: Int = 0
    private(set) var authMethod: String = ""
    /// True when the Mac accepts Apple `0x17` gesture events (High
    /// Performance mode and the server's command bitmap lists `0x17`).
    private(set) var supportsGestures = false

    /// Local zoom/pan over the aspect-fit remote screen. The renderer and
    /// the touch input mapping both read it.
    var viewport = Viewport()
    var isZoomed: Bool { viewport.isZoomed }
    /// True while the on-screen keyboard is presented for typing into the Mac.
    var softwareKeyboardVisible = false
    /// True while the app switcher is open (Command held down) from the toolbar.
    private(set) var appSwitcherActive = false
    /// True while the iPad pointer is locked to this session (relative mouse
    /// input via `GCMouse`; the iPad's own pointer and Dock are out of the way).
    var pointerLocked = false
    /// True while a hardware mouse or trackpad is attached to the iPad.
    var hasHardwareMouse = false
    /// True while the bottom session toolbar is collapsed to a small handle.
    /// Set by the toolbar's hide button or automatically when the remote
    /// cursor approaches the bottom edge of the Mac's screen.
    var toolbarHidden = false
    /// True when the current hide came from cursor proximity (so moving the
    /// cursor away from the bottom edge restores the toolbar automatically).
    private var toolbarAutoHidden = false
    /// Pointer-lock and `GCMouse` owner for this session (started by
    /// `RemoteInputView` once its view is on screen).
    @ObservationIgnored lazy var mouseCapture = MouseCaptureController(model: self)
    /// Size of the remote framebuffer in pixels, for viewport geometry.
    var contentSize: CGSize {
        CGSize(width: max(desktopWidth, 1), height: max(desktopHeight, 1))
    }
    private(set) var lastError: String?
    /// Latest remote cursor shape (hotspot + BGRA pixmap), or nil for the system cursor.
    @ObservationIgnored nonisolated(unsafe) var cursor: CursorUpdateFfi?
    @ObservationIgnored nonisolated(unsafe) var onCursor: (() -> Void)?
    /// Last pointer position in framebuffer coordinates (drawn cursor follows it).
    @ObservationIgnored nonisolated(unsafe) var pointerX: Int = 0
    @ObservationIgnored nonisolated(unsafe) var pointerY: Int = 0

    /// Dirty tiles waiting for the renderer to upload. The renderer drains this
    /// from the main thread; the storage is nonisolated so the Metal delegate
    /// can read it without hopping actors.
    @ObservationIgnored nonisolated(unsafe) var pendingTiles: [TileUpdateFfi] = []
    @ObservationIgnored nonisolated(unsafe) var onTiles: (() -> Void)?

    /// Adaptive media: the HEVC decoder and the latest decoded video frame
    /// (consumed by the renderer), plus the AAC-ELD decoder.
    let videoDecoder = HEVCDecoder()
    let audioDecoder = AACELDDecoder()
    let audioPlayer = AudioPlayer()
    @ObservationIgnored nonisolated(unsafe) var pendingVideoFrame: CVPixelBuffer?
    @ObservationIgnored nonisolated(unsafe) var onVideoFrame: (() -> Void)?
    private(set) var videoFramesDecoded = 0
    private(set) var videoAccessUnits = 0
    private(set) var audioFrames = 0

    /// True when the session was torn down for backgrounding and should be
    /// re-established when the app returns to the foreground.
    private(set) var needsReconnect = false

    /// Sticky modifiers: keysyms the toolbar has latched down on the Mac.
    /// A tap toggles one; the next key press releases it (see `sendKey`).
    private(set) var stickyModifiers: Set<UInt32> = []

    private var session: PortalSession?
    private var listener: Listener?
    private var mediaFallbackTask: Task<Void, Never>?
    private var appSwitcherRefreshTask: Task<Void, Never>?
    private var connectionID: UInt64 = 0
    private var firstTilesLogged = false

    func connect(host: Host, password: String) {
        disconnect()
        guard let port = UInt16(exactly: host.port), port > 0 else {
            lastError = "Port must be between 1 and 65535."
            phase = .failed(lastError ?? "")
            return
        }
        connectionID &+= 1
        let generation = connectionID
        phase = .connecting
        lastError = nil
        supportsGestures = false
        viewport = Viewport()
        softwareKeyboardVisible = false
        pointerLocked = false
        videoFramesDecoded = 0
        videoAccessUnits = 0
        audioFrames = 0
        firstTilesLogged = false
        Self.log.info(
            "connect: transport=\(host.transport.rawValue, privacy: .public) quality=\(host.quality.rawValue, privacy: .public) auth=\(host.authMode.rawValue, privacy: .public) hasPassword=\(!password.isEmpty, privacy: .public)"
        )

        // A Tailscale-transport host needs the embedded node: start it if it
        // is not running yet (it begins the login flow and exposes AuthURL).
        if host.transport == .tailscale {
            let tailscale = TailscaleModel.shared
            if tailscale.phase == .idle {
                tailscale.start()
            }
            if !tailscale.isRunning {
                lastError = "Sign in to Tailscale first (Tailscale button on the host list)."
                phase = .failed(lastError ?? "")
                Self.log.error("connect failed: Tailscale node is not running")
                return
            }
        }

        let options = ConnectOptionsFfi(
            host: host.address,
            port: port,
            username: host.username,
            password: password,
            authMode: Self.authMode(host.authMode),
            transport: Self.transport(host.transport),
            quality: Self.quality(host.quality),
            adaptiveMedia: host.quality == .highPerformance
        )
        // Decoded HEVC frames go straight to the renderer. The decoder calls
        // this on its own queue, so hop to the main actor before touching the
        // model and renderer.
        videoDecoder.begin()
        audioDecoder.begin()
        videoDecoder.onFrame = { [weak self] pixelBuffer, _ in
            Task { @MainActor [weak self] in
                self?.didDecodeVideoFrame(pixelBuffer)
            }
        }
        // Decoded AAC-ELD PCM goes to the audio player.
        audioDecoder.onSamples = { [weak self] samples, frames in
            self?.audioPlayer.play(samples: samples, frames: frames)
        }
        let listener = Listener { [weak self] event in
            Task { @MainActor in self?.handle(event, from: generation) }
        }
        self.listener = listener
        self.session = PortalSession.connect(options: options, listener: listener)
        if host.quality == .highPerformance {
            startMediaFallbackWatchdog()
        }
    }

    func disconnect() {
        connectionID &+= 1
        mouseCapture.stop()
        releaseStickyModifiers()
        endAppSwitcher()
        cancelAppSwitcherRefresh()
        mediaFallbackTask?.cancel()
        mediaFallbackTask = nil
        session?.disconnect()
        session = nil
        listener = nil
        releaseMedia()
        viewport = Viewport()
        softwareKeyboardVisible = false
        pointerLocked = false
        needsReconnect = false
        phase = .closed
    }

    /// Tear the session down before iOS suspends the process. The socket is
    /// dead on return, so reconnecting on foreground is faster and cleaner
    /// than waiting for a half-open connection to time out.
    func suspendForBackground() {
        guard phase == .streaming || phase == .connecting else { return }
        connectionID &+= 1
        mouseCapture.stop()
        releaseStickyModifiers()
        endAppSwitcher()
        cancelAppSwitcherRefresh()
        mediaFallbackTask?.cancel()
        mediaFallbackTask = nil
        session?.disconnect()
        session = nil
        listener = nil
        releaseMedia()
        viewport = Viewport()
        softwareKeyboardVisible = false
        pointerLocked = false
        needsReconnect = true
        phase = .idle
    }

    /// Drop renderer callbacks, decoders and audio, breaking any references
    /// into the view hierarchy so a finished session can deallocate.
    private func releaseMedia() {
        onTiles = nil
        onCursor = nil
        onVideoFrame = nil
        pendingTiles.removeAll()
        pendingVideoFrame = nil
        videoDecoder.invalidate()
        audioDecoder.invalidate()
        audioPlayer.stop()
    }

    func sendKey(down: Bool, keysym: UInt32) {
        session?.keyEvent(down: down, keysym: keysym)
        if down && keysym == Keysym.escape && appSwitcherActive {
            appSwitcherActive = false
            // Let the matching key-up reach the Mac before forcing a screen read.
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: .milliseconds(30))
                self?.requestOverviewRefresh()
            }
        }
    }

    /// Present the on-screen keyboard.
    func showSoftwareKeyboard() {
        softwareKeyboardVisible = true
    }

    /// Dismiss the on-screen keyboard.
    func hideSoftwareKeyboard() {
        softwareKeyboardVisible = false
    }

    /// Toggle the on-screen keyboard from the session toolbar.
    func toggleSoftwareKeyboard() {
        softwareKeyboardVisible.toggle()
    }

    /// Toggle mouse pointer capture (pointer lock) from the session toolbar.
    func toggleMouseCapture() {
        mouseCapture.toggleCapture()
    }

    /// Watches the first seconds of a High Performance adaptive-media session:
    /// if no HEVC frame decodes, drop the media stream and resume the TCP
    /// framebuffer so the remote screen still appears.
    private func startMediaFallbackWatchdog() {
        mediaFallbackTask?.cancel()
        mediaFallbackTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard let self, !Task.isCancelled else { return }
            guard self.videoFramesDecoded == 0 else { return }
            Self.log.info("no HEVC frames decoded; falling back to the framebuffer")
            self.session?.fallbackToFramebuffer()
        }
    }

    /// Called on the main actor for each decoded HEVC frame.
    private func didDecodeVideoFrame(_ pixelBuffer: CVPixelBuffer) {
        pendingVideoFrame = pixelBuffer
        videoFramesDecoded += 1
        if videoFramesDecoded == 1 || videoFramesDecoded % 60 == 0 {
            Self.log.info(
                "video frames decoded: \(self.videoFramesDecoded, privacy: .public)"
            )
        }
        onVideoFrame?()
    }

    /// Type text from the on-screen keyboard as key down/up pairs. Any latched
    /// sticky modifier applies to the next character and is released after it,
    /// matching the hardware-keyboard path.
    func typeText(_ text: String) {
        for keysym in Keysym.keysyms(forText: text) {
            sendKey(down: true, keysym: keysym)
            sendKey(down: false, keysym: keysym)
            releaseStickyModifiers()
        }
    }

    /// Send the on-screen keyboard's delete key.
    func typeBackspace() {
        sendKey(down: true, keysym: Keysym.backSpace)
        sendKey(down: false, keysym: Keysym.backSpace)
        releaseStickyModifiers()
    }

    /// Open macOS's App Exposé with Control+Down. App Exposé stays on screen
    /// until a window is chosen; `cycleAppSwitcher()` sends Tab to show the
    /// windows of the next application, and tapping a window on the remote
    /// screen switches to that app.
    func beginAppSwitcher() {
        guard !appSwitcherActive else { return }
        releaseStickyModifiers()
        appSwitcherActive = true
        sendKey(down: true, keysym: Keysym.controlLeft)
        sendKey(down: true, keysym: Keysym.down)
        sendKey(down: false, keysym: Keysym.down)
        sendKey(down: false, keysym: Keysym.controlLeft)
        requestOverviewRefresh()
    }

    /// In App Exposé, Tab cycles through the open applications' windows.
    func cycleAppSwitcher() {
        guard appSwitcherActive else { return }
        sendKey(down: true, keysym: Keysym.tab)
        sendKey(down: false, keysym: Keysym.tab)
        requestOverviewRefresh()
    }

    /// One tap on the toolbar control: open App Exposé, then advance one
    /// application per tap while it is open.
    func appSwitcherTapped() {
        if appSwitcherActive {
            cycleAppSwitcher()
        } else {
            beginAppSwitcher()
        }
    }

    /// Clear the overview state without selecting anything (teardown and
    /// backgrounding). Escape closes App Exposé on the Mac so it does not stay
    /// open after the session goes away.
    func endAppSwitcher() {
        guard appSwitcherActive else { return }
        appSwitcherActive = false
        if phase == .streaming {
            session?.keyEvent(down: true, keysym: Keysym.escape)
            session?.keyEvent(down: false, keysym: Keysym.escape)
        }
        cancelAppSwitcherRefresh()
    }

    /// A tap on the remote screen selects a window in App Exposé (closing the
    /// overview). Keep the toolbar state in sync and force a fresh read of
    /// the app now coming forward.
    @discardableResult
    func noteRemoteTap() -> Bool {
        guard appSwitcherActive else { return false }
        appSwitcherActive = false
        requestOverviewRefresh()
        return true
    }

    /// App Exposé and the app-switching animation are WindowServer overlays
    /// that the Mac does not report as incremental framebuffer changes. Force
    /// a full-screen read now and another once the animation settles; the
    /// Rust side coalesces requests so slow captures never build a backlog.
    private func requestOverviewRefresh() {
        guard phase == .streaming else { return }
        session?.requestAppSwitcherRefresh()
        appSwitcherRefreshTask?.cancel()
        appSwitcherRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(250))
            guard let self, !Task.isCancelled else { return }
            self.session?.requestAppSwitcherRefresh()
        }
    }

    private func cancelAppSwitcherRefresh() {
        appSwitcherRefreshTask?.cancel()
        appSwitcherRefreshTask = nil
    }

    /// Latch a modifier down (or release it) from the toolbar. A latched
    /// modifier stays down on the Mac until it is tapped again or a key is
    /// typed, which is what makes ⌃/⌥/⌘ usable on a touch screen.
    func toggleStickyModifier(_ keysym: UInt32) {
        if stickyModifiers.contains(keysym) {
            stickyModifiers.remove(keysym)
            session?.keyEvent(down: false, keysym: keysym)
        } else {
            stickyModifiers.insert(keysym)
            session?.keyEvent(down: true, keysym: keysym)
        }
    }

    /// Release every latched modifier (after a key press, or on teardown).
    func releaseStickyModifiers() {
        for keysym in stickyModifiers {
            session?.keyEvent(down: false, keysym: keysym)
        }
        stickyModifiers.removeAll()
    }

    func sendPointer(buttons: UInt8, x: UInt16, y: UInt16) {
        pointerX = Int(x)
        pointerY = Int(y)
        updatePointerEdgeState(y: Int(y))
        session?.pointerEvent(buttons: buttons, x: x, y: y)
    }

    private func updatePointerEdgeState(y: Int) {
        let h = max(desktopHeight, 1)
        let near = y >= Int(Double(h) * 0.88)
        if near {
            if !toolbarHidden {
                toolbarHidden = true
                toolbarAutoHidden = true
            }
        } else if toolbarAutoHidden {
            toolbarHidden = false
            toolbarAutoHidden = false
        }
    }

    /// Hide or show the bottom toolbar from its button or the collapsed handle.
    func toggleToolbarHidden() {
        toolbarHidden.toggle()
        toolbarAutoHidden = false
    }

    /// Release a locked mouse pointer (Escape, banner tap, or toolbar button).
    func releasePointerLock() {
        mouseCapture.releaseCapture()
        pointerLocked = false
    }

    /// Pointer event with an explicit click count (Apple 0x10 when the server
    /// accepts it so the Mac does not chain clicks itself, RFB PointerEvent
    /// otherwise).
    func sendPointerClick(buttons: UInt8, x: UInt16, y: UInt16, clicks: UInt8) {
        pointerX = Int(x)
        pointerY = Int(y)
        updatePointerEdgeState(y: Int(y))
        session?.pointerClickEvent(buttons: buttons, x: x, y: y, clicks: clicks)
    }

    /// Move the pointer to `(x, y)` with no buttons held (hover).
    func sendPointerMove(x: UInt16, y: UInt16) {
        sendPointer(buttons: 0, x: x, y: y)
    }

    /// Click a button once at `(x, y)`: move there first with no button held,
    /// press with click count, then release. Moving first ensures the Mac's
    /// cursor is over the target before the press lands.
    func sendClick(buttons: UInt8, x: UInt16, y: UInt16, clicks: UInt8 = 1) {
        sendPointer(buttons: 0, x: x, y: y)
        sendPointerClick(buttons: buttons, x: x, y: y, clicks: clicks)
        sendPointerClick(buttons: 0, x: x, y: y, clicks: clicks)
        if buttons == 4 {
            noteRemoteTap()
        }
    }

    /// Scroll the remote content by `(dx, dy)` at `(x, y)`. Positive `dy`
    /// moves content down (scrolls up the page); positive `dx` moves content
    /// right (scrolls left). `phase` is the IOHID/CGScrollPhase value for
    /// continuous scrolls (`1` began, `2` changed, `4` ended, `8` cancelled);
    /// `discrete` marks mouse-wheel notches (in notches, not points).
    func sendScroll(dx: Double, dy: Double, x: UInt16, y: UInt16, phase: UInt32, discrete: Bool) {
        session?.scrollEvent(dx: dx, dy: dy, x: x, y: y, phase: phase, discrete: discrete)
    }

    /// Apple `0x17` Magnify (pinch) event; `by` is the magnification delta
    /// since the previous event (`0.1` = ten percent larger).
    func sendMagnify(by: Double, x: UInt16, y: UInt16, phase: UInt64, mask: UInt64) {
        session?.magnifyEvent(by: by, x: x, y: y, phase: phase, mask: mask)
    }

    /// Scale the viewport relative to `base` (the viewport when the pinch
    /// began), keeping the content under `anchor` fixed.
    func zoomViewport(from base: Viewport, by scale: CGFloat, anchor: CGPoint, container: CGSize) {
        viewport = base.zoomed(
            to: base.scale * scale,
            anchor: anchor,
            container: container,
            content: contentSize
        )
    }

    /// Pan the zoomed view by a translation in view points.
    func panViewport(by translation: CGPoint, container: CGSize) {
        viewport = viewport.panned(by: translation, container: container, content: contentSize)
    }

    /// Return to the aspect-fit view.
    func resetViewport() {
        viewport = Viewport()
    }

    /// Apple `0x17` Rotate event; `degrees` is positive counter-clockwise.
    func sendRotate(degrees: Double, x: UInt16, y: UInt16, phase: UInt64, mask: UInt64) {
        session?.rotateEvent(degrees: degrees, x: x, y: y, phase: phase, mask: mask)
    }

    /// Apple `0x17` Look Up event.
    func sendLookUp(x: UInt16, y: UInt16) {
        session?.lookUpEvent(x: x, y: y)
    }

    /// Ask the server to resize the virtual display (High Performance only).
    func requestResize(width: UInt16, height: UInt16) {
        session?.requestResize(width: width, height: height)
    }

    func sendCutText(_ text: String) {
        session?.clientCutText(text: text)
    }

    func requestRefresh() {
        session?.requestRefresh()
    }

    func handle(_ event: SessionEventFfi) {
        apply(event)
    }

    private func handle(_ event: SessionEventFfi, from generation: UInt64) {
        guard generation == connectionID else { return }
        apply(event)
    }

    private func apply(_ event: SessionEventFfi) {
        switch event {
        case .state(let state):
            switch state {
            case .streaming:
                phase = .streaming
            case .closed:
                // An error event arrives right before the closed state: keep
                // the failure on screen instead of replacing it with the
                // generic "Session ended" view.
                softwareKeyboardVisible = false
                pointerLocked = false
                mediaFallbackTask?.cancel()
                mediaFallbackTask = nil
                endAppSwitcher()
                cancelAppSwitcherRefresh()
                releaseMedia()
                connectionID &+= 1
                if case .failed = phase {
                    break
                }
                phase = .closed
                Self.log.info("session closed")
            case .connecting, .authenticating, .negotiating, .resolving, .reconnecting:
                phase = .connecting
            case .idle:
                phase = .idle
            }
        case .info(let info):
            desktopName = info.desktopName
            desktopWidth = Int(info.width)
            desktopHeight = Int(info.height)
            if pointerX == 0 && pointerY == 0 {
                pointerX = Int(info.width) / 2
                pointerY = Int(info.height) / 2
            }
            authMethod = info.authMethod
            supportsGestures = info.supportsGestures
            Self.log.info(
                "session info: protocol=\(info.protocol, privacy: .public) auth=\(info.authMethod, privacy: .public) desktop=\(info.width)x\(info.height) gestures=\(info.supportsGestures, privacy: .public)"
            )
        case .tiles(let tiles, let width, let height):
            desktopWidth = Int(width)
            desktopHeight = Int(height)
            if !firstTilesLogged {
                firstTilesLogged = true
                Self.log.info(
                    "first tiles: count=\(tiles.count, privacy: .public) size=\(width)x\(height, privacy: .public)"
                )
            }
            pendingTiles.append(contentsOf: tiles)
            if pendingTiles.count > 4096 {
                pendingTiles.removeFirst(pendingTiles.count - 4096)
            }
            onTiles?()
        case .resize(let width, let height):
            desktopWidth = Int(width)
            desktopHeight = Int(height)
            Self.log.info("resize: \(width)x\(height)")
        case .cursor(let cursor):
            self.cursor = cursor
            onCursor?()
        case .videoAccessUnit(let data, let timestamp, let ssrc, let isKeyframe):
            videoAccessUnits += 1
            if videoAccessUnits == 1 {
                Self.log.info(
                    "first video access unit: bytes=\(data.count, privacy: .public) keyframe=\(isKeyframe, privacy: .public) ssrc=\(ssrc, privacy: .public)"
                )
            }
            videoDecoder.decode(data: data, timestamp: timestamp, isKeyframe: isKeyframe)
        case .audioFrame(let data, _, _):
            audioFrames += 1
            if audioFrames == 1 {
                Self.log.info("first audio frame: bytes=\(data.count, privacy: .public)")
            }
            audioDecoder.decode(data: data)
        case .bell, .clipboard:
            break
        case .error(let message):
            lastError = message
            softwareKeyboardVisible = false
            pointerLocked = false
            mediaFallbackTask?.cancel()
            mediaFallbackTask = nil
            endAppSwitcher()
            cancelAppSwitcherRefresh()
            releaseMedia()
            connectionID &+= 1
            phase = .failed(message)
            Self.log.error("session error: \(message, privacy: .public)")
        }
    }

    private static func authMode(_ choice: AuthModeChoice) -> AuthMode {
        switch choice {
        case .auto: .auto
        case .account: .account
        case .vncPassword: .vncPassword
        }
    }

    private static func transport(_ choice: TransportChoice) -> TransportConfig {
        switch choice {
        case .direct: .direct
        case .tailscale: .tailscale
        }
    }

    private static func quality(_ choice: QualityChoice) -> QualityPreset {
        switch choice {
        case .highPerformance: .highPerformance
        case .balanced: .balanced
        case .lowBandwidth: .lowBandwidth
        }
    }
}

/// Adapter from the UniFFI callback protocol to a closure.
final class Listener: SessionListener, @unchecked Sendable {
    private let handler: (SessionEventFfi) -> Void
    init(_ handler: @escaping (SessionEventFfi) -> Void) { self.handler = handler }
    func onEvent(event: SessionEventFfi) { handler(event) }
}
