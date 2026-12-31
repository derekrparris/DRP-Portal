// SPDX-License-Identifier: Apache-2.0
import Testing
@testable import DRP_Portal

/// The HID → X11 keysym table. Values are the `keysymdef.h` constants and the
/// usages are `UIKeyboardHIDUsage` raw values (UIKeyConstants.h).
struct KeysymTests {
    @Test func lettersMapToLowercaseAscii() {
        // HID 0x04 = 'a' … 0x1D = 'z'
        #expect(Keysym.forHIDUsage(0x04) == 0x61)
        #expect(Keysym.forHIDUsage(0x1D) == 0x7A)
        #expect(Keysym.forHIDUsage(0x0D) == 0x6A) // j
    }

    @Test func digitsMapToAsciiDigits() {
        #expect(Keysym.forHIDUsage(0x1E) == 0x31) // 1
        #expect(Keysym.forHIDUsage(0x26) == 0x39) // 9
        #expect(Keysym.forHIDUsage(0x27) == 0x30) // 0
    }

    @Test func punctuationMatchesX11Keysyms() {
        #expect(Keysym.forHIDUsage(0x2D) == 0x2D) // -
        #expect(Keysym.forHIDUsage(0x2E) == 0x3D) // =
        #expect(Keysym.forHIDUsage(0x2F) == 0x5B) // [
        #expect(Keysym.forHIDUsage(0x30) == 0x5D) // ]
        #expect(Keysym.forHIDUsage(0x31) == 0x5C) // \
        #expect(Keysym.forHIDUsage(0x33) == 0x3B) // ;
        #expect(Keysym.forHIDUsage(0x34) == 0x27) // '
        #expect(Keysym.forHIDUsage(0x35) == 0x60) // `
        #expect(Keysym.forHIDUsage(0x36) == 0x2C) // ,
        #expect(Keysym.forHIDUsage(0x37) == 0x2E) // .
        #expect(Keysym.forHIDUsage(0x38) == 0x2F) // /
    }

    @Test func editingAndNavigationKeys() {
        #expect(Keysym.forHIDUsage(0x28) == Keysym.returnKey)
        #expect(Keysym.forHIDUsage(0x29) == Keysym.escape)
        #expect(Keysym.forHIDUsage(0x2A) == Keysym.backSpace)
        #expect(Keysym.forHIDUsage(0x2B) == Keysym.tab)
        #expect(Keysym.forHIDUsage(0x2C) == 0x20) // space
        #expect(Keysym.forHIDUsage(0x4C) == Keysym.delete) // forward delete
        #expect(Keysym.forHIDUsage(0x50) == Keysym.left)
        #expect(Keysym.forHIDUsage(0x52) == Keysym.up)
        #expect(Keysym.forHIDUsage(0x4F) == Keysym.right)
        #expect(Keysym.forHIDUsage(0x51) == Keysym.down)
    }

    @Test func functionKeysRunFromF1() {
        #expect(Keysym.forHIDUsage(0x3A) == 0xFFBE) // F1
        #expect(Keysym.forHIDUsage(0x45) == 0xFFC9) // F12
        #expect(Keysym.forHIDUsage(0x3A + 4) == 0xFFC2) // F5
    }

    @Test func modifiersUseTheLeftAndRightKeysyms() {
        #expect(Keysym.forHIDUsage(0xE0) == Keysym.controlLeft)
        #expect(Keysym.forHIDUsage(0xE1) == Keysym.shiftLeft)
        #expect(Keysym.forHIDUsage(0xE2) == Keysym.altLeft)
        #expect(Keysym.forHIDUsage(0xE3) == Keysym.superLeft)
        #expect(Keysym.forHIDUsage(0xE4) == Keysym.controlRight)
        #expect(Keysym.forHIDUsage(0xE5) == Keysym.shiftRight)
        #expect(Keysym.forHIDUsage(0xE6) == Keysym.altRight)
        #expect(Keysym.forHIDUsage(0xE7) == Keysym.superRight)
        for usage in 0xE0...0xE7 {
            #expect(Keysym.isModifier(usage))
        }
        #expect(!Keysym.isModifier(0x04))
    }

    @Test func commandUsesTheSuperKeysyms() {
        // macOS Screen Sharing maps X11 Super_L/Super_R to Command.
        #expect(Keysym.superLeft == 0xFFEB)
        #expect(Keysym.superRight == 0xFFEC)
        #expect(Keysym.forHIDUsage(0xE3) == 0xFFEB)
        #expect(Keysym.forHIDUsage(0xE7) == 0xFFEC)
        #expect(Keysym.tab == 0xFF09)
    }

    @Test func keypadUsesTheKeypadKeysyms() {
        #expect(Keysym.forHIDUsage(0x58) == Keysym.kpEnter)
        #expect(Keysym.forHIDUsage(0x59) == 0xFFB1) // KP_1
        #expect(Keysym.forHIDUsage(0x62) == Keysym.kp0)
        #expect(Keysym.forHIDUsage(0x63) == Keysym.kpDecimal)
        #expect(Keysym.forHIDUsage(0x57) == Keysym.kpAdd)
    }

    @Test func unmappedUsagesReturnNil() {
        // Media keys, language keys and reserved ranges have no X11 keysym.
        #expect(Keysym.forHIDUsage(0x00) == nil)
        #expect(Keysym.forHIDUsage(0x7F) == nil) // Mute
        #expect(Keysym.forHIDUsage(0x90) == nil) // LANG1
        #expect(Keysym.forHIDUsage(0xFF) == nil)
    }

    @Test func chordCharactersMapToKeysyms() {
        #expect(Keysym.forCharacter("q") == 0x71)
        #expect(Keysym.forCharacter(" ") == 0x20)
        #expect(Keysym.forCharacter("\t") == Keysym.tab)
        #expect(Keysym.forCharacter("`") == 0x60)
        #expect(Keysym.forCharacter("ab") == nil)
    }

    @Test func typedCharactersMapToKeysyms() {
        #expect(Keysym.forTypedCharacter("a") == 0x61)
        #expect(Keysym.forTypedCharacter("A") == 0x41)
        #expect(Keysym.forTypedCharacter("!") == 0x21)
        #expect(Keysym.forTypedCharacter(" ") == 0x20)
        #expect(Keysym.forTypedCharacter("\n") == Keysym.returnKey)
        #expect(Keysym.forTypedCharacter("\r\n") == Keysym.returnKey)
        #expect(Keysym.forTypedCharacter("\t") == Keysym.tab)
    }

    @Test func nonASCIITypedCharactersUseUnicodeKeysyms() {
        #expect(Keysym.forTypedCharacter("é") == 0x00E9)
        #expect(Keysym.forTypedCharacter("⌘") == 0x01002318)
        #expect(Keysym.forTypedCharacter("😀") == 0x0101F600)
    }

    @Test func textExpandsToKeysymsInOrder() {
        #expect(Keysym.keysyms(forText: "Hi!\n") == [0x48, 0x69, 0x21, Keysym.returnKey])
        #expect(Keysym.keysyms(forText: "") == [])
    }
}
