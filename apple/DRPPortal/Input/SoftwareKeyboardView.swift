// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// First-responder view that turns the system on-screen keyboard into RFB key
/// events. It is active only while `model.softwareKeyboardVisible` is true;
/// the hardware keyboard capture resumes when it resigns.
struct SoftwareKeyboardView: UIViewRepresentable {
    let model: PortalSessionModel

    func makeCoordinator() -> HardwareKeyboardView.Coordinator {
        HardwareKeyboardView.Coordinator(model: model)
    }

    func makeUIView(context: Context) -> SoftwareKeyboardInputView {
        let view = SoftwareKeyboardInputView()
        view.coordinator = context.coordinator
        // Only become first responder when the keyboard is asked for.
        view.automaticallyBecomesFirstResponder = false
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ uiView: SoftwareKeyboardInputView, context: Context) {
        uiView.coordinator = context.coordinator
        context.coordinator.model = model
        if model.softwareKeyboardVisible {
            uiView.becomeFirstResponderIfNeeded()
        } else if uiView.isFirstResponder {
            _ = uiView.resignFirstResponder()
        }
    }
}

/// Custom text input receiver for the on-screen keyboard. Text goes through
/// `insertText`/`deleteBackward`; non-text hardware keys (arrows, Tab, Escape,
/// modifiers) keep using the inherited `pressesBegan`/`pressesEnded` handling
/// while this view is first responder.
final class SoftwareKeyboardInputView: KeyboardCaptureView, UIKeyInput {
    /// Always true: the remote field may contain text even though this view
    /// holds none, so the delete key stays enabled on the keyboard.
    var hasText: Bool { true }

    var autocorrectionType: UITextAutocorrectionType = .no
    var autocapitalizationType: UITextAutocapitalizationType = .none
    var spellCheckingType: UITextSpellCheckingType = .no
    var smartQuotesType: UITextSmartQuotesType = .no
    var smartDashesType: UITextSmartDashesType = .no
    var smartInsertDeleteType: UITextSmartInsertDeleteType = .no
    var keyboardType: UIKeyboardType = .default
    var returnKeyType: UIReturnKeyType = .default
    var enablesReturnKeyAutomatically = false
    var isSecureTextEntry = false

    private lazy var accessoryBar: UIToolbar = {
        let bar = UIToolbar(frame: CGRect(x: 0, y: 0, width: 320, height: 44))
        let hide = UIBarButtonItem(
            title: "Hide Keyboard",
            style: .done,
            target: self,
            action: #selector(hideKeyboard)
        )
        bar.items = [UIBarButtonItem(systemItem: .flexibleSpace), hide]
        return bar
    }()

    override var inputAccessoryView: UIView? { accessoryBar }

    func insertText(_ text: String) {
        coordinator?.model.typeText(text)
    }

    func deleteBackward() {
        coordinator?.model.typeBackspace()
    }

    override func resignFirstResponder() -> Bool {
        let wasFirstResponder = isFirstResponder
        let resigned = super.resignFirstResponder()
        if wasFirstResponder && resigned {
            // The system can dismiss the keyboard itself (the iPad dismiss
            // key, for example). Report that back to the model after the
            // current view update finishes.
            Task { @MainActor [weak self] in
                guard let self, !self.isFirstResponder else { return }
                self.coordinator?.model.hideSoftwareKeyboard()
            }
        }
        return resigned
    }

    @objc private func hideKeyboard() {
        coordinator?.model.hideSoftwareKeyboard()
    }
}
