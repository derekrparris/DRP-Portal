// SPDX-License-Identifier: Apache-2.0
import Foundation

/// X11 keysyms for the keys a hardware keyboard can produce.
///
/// RFB carries keyboard input as X11 keysyms (`KeyEvent`, rfbproto). UIKit
/// reports physical keys as USB HID usage codes (`UIKey.keyCode`), so this
/// table is the bridge between the two. Values are the X11 `keysymdef.h`
/// constants; printable ASCII keysyms equal their ASCII code, which is why the
/// letter and digit ranges are computed rather than listed.
///
/// The table is the US layout: a key's keysym is its unshifted character and
/// the Mac applies the modifiers it has been told are held. That keeps the
/// mapping independent of the iPad's layout and matches what a Mac expects
/// from a US keyboard.
enum Keysym {
    // Modifiers
    static let shiftLeft: UInt32 = 0xffe1
    static let shiftRight: UInt32 = 0xffe2
    static let controlLeft: UInt32 = 0xffe3
    static let controlRight: UInt32 = 0xffe4
    static let capsLock: UInt32 = 0xffe5
    static let altLeft: UInt32 = 0xffe9
    static let altRight: UInt32 = 0xffea
    /// macOS's Command key is X11's Super modifier: macOS Screen Sharing maps
    /// Super_L/Super_R to left/right Command (Meta_L is not Command).
    static let superLeft: UInt32 = 0xffeb
    static let superRight: UInt32 = 0xffec

    // Editing / navigation
    static let backSpace: UInt32 = 0xff08
    static let tab: UInt32 = 0xff09
    static let returnKey: UInt32 = 0xff0d
    static let escape: UInt32 = 0xff1b
    static let delete: UInt32 = 0xffff
    static let home: UInt32 = 0xff50
    static let left: UInt32 = 0xff51
    static let up: UInt32 = 0xff52
    static let right: UInt32 = 0xff53
    static let down: UInt32 = 0xff54
    static let pageUp: UInt32 = 0xff55
    static let pageDown: UInt32 = 0xff56
    static let end: UInt32 = 0xff57
    static let insert: UInt32 = 0xff63

    // Function keys (F1 = 0xffbe … F12 = 0xffc9)
    static let f1: UInt32 = 0xffbe

    // Keypad
    static let numLock: UInt32 = 0xff7f
    static let kpEnter: UInt32 = 0xff8d
    static let kpMultiply: UInt32 = 0xffaa
    static let kpAdd: UInt32 = 0xffab
    static let kpSubtract: UInt32 = 0xffad
    static let kpDecimal: UInt32 = 0xffae
    static let kpDivide: UInt32 = 0xffaf
    static let kp0: UInt32 = 0xffb0
    static let kpEqual: UInt32 = 0xffbd

    /// The keysym for a USB HID usage code, or `nil` when the key has no
    /// mapping (media keys, language keys, reserved ranges).
    ///
    /// `usage` is `UIKey.keyCode.rawValue` (see `UIKeyConstants.h`).
    static func forHIDUsage(_ usage: Int) -> UInt32? {
        switch usage {
        // a…z (HID 0x04…0x1D) → 'a'…'z'
        case 0x04...0x1D:
            return 0x61 + UInt32(usage - 0x04)
        // 1…9 (HID 0x1E…0x26) → '1'…'9'
        case 0x1E...0x26:
            return 0x31 + UInt32(usage - 0x1E)
        // 0 (HID 0x27)
        case 0x27: return 0x30

        case 0x28: return returnKey
        case 0x29: return escape
        case 0x2A: return backSpace
        case 0x2B: return tab
        case 0x2C: return 0x20 // space
        case 0x2D: return 0x2D // -
        case 0x2E: return 0x3D // =
        case 0x2F: return 0x5B // [
        case 0x30: return 0x5D // ]
        case 0x31: return 0x5C // \
        case 0x32: return 0x23 // non-US #
        case 0x33: return 0x3B // ;
        case 0x34: return 0x27 // '
        case 0x35: return 0x60 // `
        case 0x36: return 0x2C // ,
        case 0x37: return 0x2E // .
        case 0x38: return 0x2F // /
        case 0x39: return capsLock

        // F1…F12 (HID 0x3A…0x45) → 0xffbe…0xffc9
        case 0x3A...0x45:
            return f1 + UInt32(usage - 0x3A)

        case 0x46: return 0xff61 // Print Screen
        case 0x47: return 0xff14 // Scroll Lock
        case 0x48: return 0xff13 // Pause
        case 0x49: return insert
        case 0x4A: return home
        case 0x4B: return pageUp
        case 0x4C: return delete
        case 0x4D: return end
        case 0x4E: return pageDown
        case 0x4F: return right
        case 0x50: return left
        case 0x51: return down
        case 0x52: return up

        // Keypad
        case 0x53: return numLock
        case 0x54: return kpDivide
        case 0x55: return kpMultiply
        case 0x56: return kpSubtract
        case 0x57: return kpAdd
        case 0x58: return kpEnter
        // KP_1…KP_9 (HID 0x59…0x61) → 0xffb1…0xffb9
        case 0x59...0x61:
            return kp0 + 1 + UInt32(usage - 0x59)
        case 0x62: return kp0
        case 0x63: return kpDecimal
        case 0x67: return kpEqual

        // Modifiers
        case 0xE0: return controlLeft
        case 0xE1: return shiftLeft
        case 0xE2: return altLeft
        case 0xE3: return superLeft
        case 0xE4: return controlRight
        case 0xE5: return shiftRight
        case 0xE6: return altRight
        case 0xE7: return superRight

        default: return nil
        }
    }


    /// The keysym for a `UIKeyCommand` input string (a single character, or
    /// the tab/space/backtick the chord table uses).
    static func forCharacter(_ character: String) -> UInt32? {
        switch character {
        case "\t": return tab
        case "\r", "\n": return returnKey
        case "\u{1b}": return escape
        case " ": return 0x20
        default: break
        }
        guard character.count == 1, let scalar = character.unicodeScalars.first else {
            return nil
        }
        let value = scalar.value
        // Printable ASCII maps to itself (letters are lowercase in the chord
        // table; the Mac applies the modifiers).
        if value >= 0x20 && value <= 0x7E {
            return value
        }
        return nil
    }

    /// The keysym for a character produced by the on-screen keyboard.
    ///
    /// Printable ASCII is its own keysym, Latin-1 matches its code point,
    /// and everything else uses X11's Unicode keysyms
    /// (`0x01000000 | code point`). The Mac applies the character's case and
    /// symbols itself, so shifted characters (`A`, `!`) map to their own keysyms.
    static func forTypedCharacter(_ character: Character) -> UInt32? {
        switch character {
        case "\r\n", "\r", "\n": return returnKey
        case "\t": return tab
        case "\u{1b}": return escape
        default: break
        }
        let scalars = character.unicodeScalars
        guard scalars.count == 1, let scalar = scalars.first else { return nil }
        let value = scalar.value
        if value >= 0x20 && value <= 0x7E { return value }
        if value >= 0xA0 && value <= 0xFF { return value }
        if value > 0xFF && value <= 0x10FFFF { return 0x0100_0000 | value }
        return nil
    }

    /// Keysyms for text produced by the on-screen keyboard, in order.
    /// Characters with no keysym are skipped.
    static func keysyms(forText text: String) -> [UInt32] {
        text.compactMap(forTypedCharacter)
    }

    /// True for the eight modifier usages (HID 0xE0…0xE7).
    static func isModifier(_ usage: Int) -> Bool {
        (0xE0...0xE7).contains(usage)
    }
}
