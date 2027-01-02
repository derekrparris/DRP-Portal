// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import UIKit

/// Invisible first-responder view that turns hardware-keyboard presses into
/// RFB `KeyEvent` messages.
///
/// UIKit reports physical keys as USB HID usage codes; `Keysym` maps those to
/// X11 keysyms, which is what RFB carries. Modifier state is taken from
/// `UIKey.modifierFlags` on every press, so the Mac sees a modifier go down
/// before the key it modifies even when the modifier's own press is not
/// delivered separately.
///
/// The system-reserved chords (⌘Q, ⌘H, ⌘Space, ⌘Tab, …) never reach
/// `pressesBegan`; they are claimed with `UIKeyCommand` and
/// `wantsPriorityOverSystemBehavior` so they go to the Mac instead of the iPad.
struct HardwareKeyboardView: UIViewRepresentable {
    let model: PortalSessionModel

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeUIView(context: Context) -> KeyboardCaptureView {
        let view = KeyboardCaptureView()
        view.coordinator = context.coordinator
        view.automaticallyBecomesFirstResponder = !model.softwareKeyboardVisible
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ uiView: KeyboardCaptureView, context: Context) {
        uiView.coordinator = context.coordinator
        uiView.automaticallyBecomesFirstResponder = !model.softwareKeyboardVisible
        if model.softwareKeyboardVisible {
            if uiView.isFirstResponder { _ = uiView.resignFirstResponder() }
        } else {
            uiView.becomeFirstResponderIfNeeded()
        }
    }

    @MainActor
    final class Coordinator {
        var model: PortalSessionModel
        /// Keysyms currently down on the Mac, so a modifier is sent once.
        private var modifiersDown: Set<UInt32> = []

        init(model: PortalSessionModel) { self.model = model }

        /// Send the modifier transitions implied by `flags`.
        func syncModifiers(_ flags: UIKeyModifierFlags) {
            let wanted = Set<UInt32>([
                flags.contains(.shift) ? Keysym.shiftLeft : nil,
                flags.contains(.control) ? Keysym.controlLeft : nil,
                flags.contains(.alternate) ? Keysym.altLeft : nil,
                flags.contains(.command) ? Keysym.superLeft : nil,
            ].compactMap { $0 })

            for keysym in modifiersDown.subtracting(wanted) {
                model.sendKey(down: false, keysym: keysym)
            }
            for keysym in wanted.subtracting(modifiersDown) {
                model.sendKey(down: true, keysym: keysym)
            }
            modifiersDown = wanted
        }

        /// Release every modifier the Mac still thinks is held.
        func releaseModifiers() {
            for keysym in modifiersDown {
                model.sendKey(down: false, keysym: keysym)
            }
            modifiersDown.removeAll()
        }

        /// A key went down or up. Returns true when it was consumed.
        func handle(_ press: UIPress, down: Bool) -> Bool {
            guard let key = press.key else { return false }
            let usage = key.keyCode.rawValue
            // Escape releases a locked mouse pointer locally (like iPadOS's
            // own pointer lock) instead of being sent to the Mac.
            if usage == 0x29, model.pointerLocked {
                if down { model.releasePointerLock() }
                return true
            }
            guard let keysym = Keysym.forHIDUsage(usage) else { return false }

            // A modifier press carries no characters; send it directly and let
            // `syncModifiers` see it as already down.
            if Keysym.isModifier(usage) {
                if down {
                    // The toolbar may already have latched this modifier; the
                    // Mac has it down either way, so do not send it twice.
                    if !modifiersDown.contains(keysym) && !model.stickyModifiers.contains(keysym) {
                        model.sendKey(down: true, keysym: keysym)
                        modifiersDown.insert(keysym)
                    }
                } else if modifiersDown.remove(keysym) != nil {
                    model.sendKey(down: false, keysym: keysym)
                }
                return true
            }

            syncModifiers(key.modifierFlags)
            model.sendKey(down: down, keysym: keysym)
            // A latched toolbar modifier applies to this one key and goes up
            // after it: ⌘ down, c down, c up, ⌘ up.
            if !down { model.releaseStickyModifiers() }
            return true
        }

        /// A system-reserved chord claimed by a `UIKeyCommand`.
        ///
        /// A key command reports only the key-down, so the whole chord is sent
        /// and released here: modifiers down, key down, key up, modifiers up.
        /// Leaving the modifiers held would stick them on the Mac.
        func sendChord(_ command: UIKeyCommand) {
            guard let input = command.input, let keysym = Keysym.forCharacter(input) else { return }
            syncModifiers(command.modifierFlags)
            model.sendKey(down: true, keysym: keysym)
            model.sendKey(down: false, keysym: keysym)
            model.releaseStickyModifiers()
            releaseModifiers()
        }
    }
}

/// The responder that actually receives `pressesBegan`/`pressesEnded`.
class KeyboardCaptureView: UIView {
    weak var coordinator: HardwareKeyboardView.Coordinator?
    /// False for the on-screen keyboard responder, which becomes first
    /// responder only when software input is requested.
    var automaticallyBecomesFirstResponder = true

    override var canBecomeFirstResponder: Bool { true }

    /// Touch-transparent: the overlay sits above the remote input view and must
    /// not swallow taps or drags. Presses still reach us because they follow
    /// first-responder status, not hit testing.
    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? { nil }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if automaticallyBecomesFirstResponder {
            becomeFirstResponderIfNeeded()
        }
    }

    func becomeFirstResponderIfNeeded() {
        guard window != nil, !isFirstResponder else { return }
        becomeFirstResponder()
    }

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            handled = coordinator?.handle(press, down: true) == true || handled
        }
        if !handled { super.pressesBegan(presses, with: event) }
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            handled = coordinator?.handle(press, down: false) == true || handled
        }
        if !handled { super.pressesEnded(presses, with: event) }
    }

    override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        for press in presses {
            _ = coordinator?.handle(press, down: false)
        }
        coordinator?.releaseModifiers()
        super.pressesCancelled(presses, with: event)
    }

    /// Chords the system would otherwise take for itself.
    ///
    /// ⌘Tab is deliberately absent: the app switcher is a system gesture and
    /// no key command can claim it. Everything else here would otherwise quit,
    /// hide or switch apps on the iPad instead of reaching the Mac.
    override var keyCommands: [UIKeyCommand]? {
        let chords: [(String, UIKeyModifierFlags)] = [
            ("q", .command), ("w", .command), ("h", .command), ("m", .command),
            ("s", .command), ("z", .command), ("x", .command), ("c", .command),
            ("v", .command), ("a", .command), ("f", .command), ("n", .command),
            ("o", .command), ("p", .command), ("t", .command), ("r", .command),
            (" ", .command), ("`", .command),
        ]
        return chords.map { input, flags in
            let command = UIKeyCommand(
                input: input,
                modifierFlags: flags,
                action: #selector(handleChord(_:))
            )
            command.wantsPriorityOverSystemBehavior = true
            return command
        }
    }

    @objc private func handleChord(_ command: UIKeyCommand) {
        coordinator?.sendChord(command)
    }
}
