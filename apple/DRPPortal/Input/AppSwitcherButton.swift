// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// The `⌃↓` session-toolbar control.
///
/// Tap opens macOS's App Exposé (Control+Down). While it is open, each further
/// tap sends Tab to cycle through the open applications' windows; tapping a
/// window on the remote screen switches to that application.
struct AppSwitcherButton: UIViewRepresentable {
    let model: PortalSessionModel
    let isActive: Bool

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeUIView(context: Context) -> UIButton {
        let button = AppSwitcherUIButton(type: .system)
        button.setTitle("⌃↓", for: .normal)
        button.titleLabel?.font = .monospacedSystemFont(ofSize: 17, weight: .regular)
        button.accessibilityLabel = "Show app windows"
        button.accessibilityHint = "Tap to show all app windows; tap again to cycle apps, then tap the window you want"
        button.onAccessibilityActivate = { [weak coordinator = context.coordinator] in
            coordinator?.tapped()
        }
        button.addTarget(
            context.coordinator,
            action: #selector(Coordinator.tapped),
            for: .touchUpInside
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
        var model: PortalSessionModel

        init(model: PortalSessionModel) {
            self.model = model
        }

        @objc func tapped() {
            model.appSwitcherTapped()
        }

        /// Clear the overview state when the button goes away (view teardown).
        func releaseImmediately() {
            model.endAppSwitcher()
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
