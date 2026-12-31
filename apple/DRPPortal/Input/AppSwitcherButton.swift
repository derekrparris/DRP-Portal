// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// The `⌘⇥` session-toolbar control.
///
/// Pressing it opens macOS's app switcher (Command down + Tab), holding
/// repeats Tab every 450 ms to cycle through open apps, and lifting releases
/// Command to activate the selection. A quick tap switches to the previous app.
struct AppSwitcherButton: UIViewRepresentable {
    let model: PortalSessionModel
    let isActive: Bool

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeUIView(context: Context) -> UIButton {
        let button = AppSwitcherUIButton(type: .system)
        button.setTitle("⌘⇥", for: .normal)
        button.titleLabel?.font = .monospacedSystemFont(ofSize: 17, weight: .regular)
        button.accessibilityLabel = "Switch apps"
        button.accessibilityHint = "Tap to switch to the previous app; hold to cycle through open apps"
        button.onAccessibilityActivate = { [weak coordinator = context.coordinator] in
            coordinator?.switchAppsFromAccessibility()
        }
        button.addTarget(
            context.coordinator,
            action: #selector(Coordinator.touchDown),
            for: .touchDown
        )
        button.addTarget(
            context.coordinator,
            action: #selector(Coordinator.touchUp),
            for: [.touchUpInside, .touchUpOutside, .touchCancel]
        )
        button.setContentHuggingPriority(.required, for: .horizontal)
        button.setContentCompressionResistancePriority(.required, for: .horizontal)
        return button
    }

    func updateUIView(_ uiView: UIButton, context: Context) {
        context.coordinator.model = model
        let color = isActive ? accentColor : UIColor.label
        uiView.setTitleColor(color, for: .normal)
        uiView.setTitleColor(color, for: .highlighted)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UIButton, context: Context) -> CGSize? {
        let intrinsic = uiView.intrinsicContentSize
        return CGSize(width: max(intrinsic.width, 32), height: max(intrinsic.height, 24))
    }

    static func dismantleUIView(_ uiView: UIButton, coordinator: Coordinator) {
        coordinator.releaseImmediately()
    }

    private var accentColor: UIColor {
        UIColor(named: "AccentColor") ?? .systemBlue
    }

    @MainActor
    final class Coordinator: NSObject {
        /// Keep Command held briefly before releasing so the Mac registers the
        /// chord rather than a burst of unrelated keys.
        private static let minimumHold = Duration.milliseconds(75)
        private static let cycleInterval = Duration.milliseconds(450)

        var model: PortalSessionModel
        private var repeatTask: Task<Void, Never>?
        private var releaseTask: Task<Void, Never>?
        private var pressStart: ContinuousClock.Instant?

        init(model: PortalSessionModel) {
            self.model = model
        }

        @objc func touchDown() {
            releaseTask?.cancel()
            releaseTask = nil
            guard !model.appSwitcherActive else { return }
            pressStart = .now
            model.beginAppSwitcher()
            repeatTask?.cancel()
            repeatTask = Task { @MainActor in
                while !Task.isCancelled {
                    try? await Task.sleep(for: Self.cycleInterval)
                    guard !Task.isCancelled, model.appSwitcherActive else { break }
                    model.cycleAppSwitcher()
                }
            }
        }

        @objc func touchUp() {
            repeatTask?.cancel()
            repeatTask = nil
            guard model.appSwitcherActive else { return }
            let elapsed = pressStart.map { ContinuousClock.now - $0 } ?? Self.minimumHold
            pressStart = nil
            guard elapsed < Self.minimumHold else {
                model.endAppSwitcher()
                return
            }
            let remaining = Self.minimumHold - elapsed
            releaseTask?.cancel()
            releaseTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: remaining)
                guard !Task.isCancelled, let self else { return }
                self.model.endAppSwitcher()
                self.releaseTask = nil
            }
        }

        /// End the switcher immediately (view teardown).
        func releaseImmediately() {
            repeatTask?.cancel()
            repeatTask = nil
            releaseTask?.cancel()
            releaseTask = nil
            model.endAppSwitcher()
        }

        /// VoiceOver activation: one Command+Tab.
        func switchAppsFromAccessibility() {
            model.switchToPreviousApp()
        }
    }
}

/// UIButton that routes VoiceOver activation to the app switcher: accessibility
/// activation does not deliver a touch-down event.
final class AppSwitcherUIButton: UIButton {
    var onAccessibilityActivate: (() -> Void)?

    override func accessibilityActivate() -> Bool {
        guard let onAccessibilityActivate else { return super.accessibilityActivate() }
        onAccessibilityActivate()
        return true
    }
}
