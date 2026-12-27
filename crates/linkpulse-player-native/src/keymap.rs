//! macOS virtual keycode (`Carbon/HIToolbox kVK_*`) to Windows Virtual Key (`VK_*`) mapping.
//!
//! Produces Win32 `VK_*` codes and Moonlight/Sunshine modifier bitmasks (`MODIFIER_SHIFT`,
//! `MODIFIER_CTRL`, `MODIFIER_ALT`, `MODIFIER_META`, `MODIFIER_EXTENDED`).

/// Moonlight / Sunshine keyboard modifier flags (matching `Limelight.h`).
pub const KEY_MODIFIER_SHIFT: u8 = 0x01;
pub const KEY_MODIFIER_CTRL: u8 = 0x02;
pub const KEY_MODIFIER_ALT: u8 = 0x04;
pub const KEY_MODIFIER_META: u8 = 0x08;
pub const KEY_MODIFIER_EXTENDED: u8 = 0x10;

/// macOS `NSEventModifierFlags` bit masks used when translating AppKit flags.
pub const MAC_MOD_SHIFT: u64 = 1 << 17;
pub const MAC_MOD_CONTROL: u64 = 1 << 18;
pub const MAC_MOD_OPTION: u64 = 1 << 19;
pub const MAC_MOD_COMMAND: u64 = 1 << 20;

/// Mapped Windows Virtual Key code plus whether it requires the `MODIFIER_EXTENDED` flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedKey {
    pub vk_code: i16,
    pub extended: bool,
}

impl MappedKey {
    const fn normal(vk_code: i16) -> Self {
        Self {
            vk_code,
            extended: false,
        }
    }

    const fn extended(vk_code: i16) -> Self {
        Self {
            vk_code,
            extended: true,
        }
    }
}

/// Converts macOS `NSEventModifierFlags` into Moonlight/Sunshine `KEY_MODIFIER_*` bits.
pub fn mac_modifiers_to_moonlight(mac_modifiers: u64) -> u8 {
    let mut out = 0u8;
    if (mac_modifiers & MAC_MOD_SHIFT) != 0 {
        out |= KEY_MODIFIER_SHIFT;
    }
    if (mac_modifiers & MAC_MOD_CONTROL) != 0 {
        out |= KEY_MODIFIER_CTRL;
    }
    if (mac_modifiers & MAC_MOD_OPTION) != 0 {
        out |= KEY_MODIFIER_ALT;
    }
    if (mac_modifiers & MAC_MOD_COMMAND) != 0 {
        out |= KEY_MODIFIER_META;
    }
    out
}

/// Maps a macOS virtual keycode (`kVK_*` from `HIToolbox/Events.h`) to a Windows Virtual Key
/// (`VK_*`) and extended-key indicator.
pub fn macos_keycode_to_vk(mac_keycode: u16) -> Option<MappedKey> {
    let mapped = match mac_keycode {
        // Letters (ANSI layout)
        0x00 => MappedKey::normal(0x41), // kVK_ANSI_A -> VK_A
        0x0B => MappedKey::normal(0x42), // kVK_ANSI_B -> VK_B
        0x08 => MappedKey::normal(0x43), // kVK_ANSI_C -> VK_C
        0x02 => MappedKey::normal(0x44), // kVK_ANSI_D -> VK_D
        0x0E => MappedKey::normal(0x45), // kVK_ANSI_E -> VK_E
        0x03 => MappedKey::normal(0x46), // kVK_ANSI_F -> VK_F
        0x05 => MappedKey::normal(0x47), // kVK_ANSI_G -> VK_G
        0x04 => MappedKey::normal(0x48), // kVK_ANSI_H -> VK_H
        0x22 => MappedKey::normal(0x49), // kVK_ANSI_I -> VK_I
        0x26 => MappedKey::normal(0x4A), // kVK_ANSI_J -> VK_J
        0x28 => MappedKey::normal(0x4B), // kVK_ANSI_K -> VK_K
        0x25 => MappedKey::normal(0x4C), // kVK_ANSI_L -> VK_L
        0x2E => MappedKey::normal(0x4D), // kVK_ANSI_M -> VK_M
        0x2D => MappedKey::normal(0x4E), // kVK_ANSI_N -> VK_N
        0x1F => MappedKey::normal(0x4F), // kVK_ANSI_O -> VK_O
        0x23 => MappedKey::normal(0x50), // kVK_ANSI_P -> VK_P
        0x0C => MappedKey::normal(0x51), // kVK_ANSI_Q -> VK_Q
        0x0F => MappedKey::normal(0x52), // kVK_ANSI_R -> VK_R
        0x01 => MappedKey::normal(0x53), // kVK_ANSI_S -> VK_S
        0x11 => MappedKey::normal(0x54), // kVK_ANSI_T -> VK_T
        0x20 => MappedKey::normal(0x55), // kVK_ANSI_U -> VK_U
        0x09 => MappedKey::normal(0x56), // kVK_ANSI_V -> VK_V
        0x0D => MappedKey::normal(0x57), // kVK_ANSI_W -> VK_W
        0x07 => MappedKey::normal(0x58), // kVK_ANSI_X -> VK_X
        0x10 => MappedKey::normal(0x59), // kVK_ANSI_Y -> VK_Y
        0x06 => MappedKey::normal(0x5A), // kVK_ANSI_Z -> VK_Z

        // Top-row digits
        0x1D => MappedKey::normal(0x30), // kVK_ANSI_0 -> '0'
        0x12 => MappedKey::normal(0x31), // kVK_ANSI_1 -> '1'
        0x13 => MappedKey::normal(0x32), // kVK_ANSI_2 -> '2'
        0x14 => MappedKey::normal(0x33), // kVK_ANSI_3 -> '3'
        0x15 => MappedKey::normal(0x34), // kVK_ANSI_4 -> '4'
        0x17 => MappedKey::normal(0x35), // kVK_ANSI_5 -> '5'
        0x16 => MappedKey::normal(0x36), // kVK_ANSI_6 -> '6'
        0x1A => MappedKey::normal(0x37), // kVK_ANSI_7 -> '7'
        0x1C => MappedKey::normal(0x38), // kVK_ANSI_8 -> '8'
        0x19 => MappedKey::normal(0x39), // kVK_ANSI_9 -> '9'

        // Punctuation & symbols (US ANSI)
        0x18 => MappedKey::normal(0xBB), // kVK_ANSI_Equal -> VK_OEM_PLUS
        0x1B => MappedKey::normal(0xBD), // kVK_ANSI_Minus -> VK_OEM_MINUS
        0x21 => MappedKey::normal(0xDB), // kVK_ANSI_LeftBracket -> VK_OEM_4
        0x1E => MappedKey::normal(0xDD), // kVK_ANSI_RightBracket -> VK_OEM_6
        0x27 => MappedKey::normal(0xDE), // kVK_ANSI_Quote -> VK_OEM_7
        0x29 => MappedKey::normal(0xBA), // kVK_ANSI_Semicolon -> VK_OEM_1
        0x2A => MappedKey::normal(0xDC), // kVK_ANSI_Backslash -> VK_OEM_5
        0x2B => MappedKey::normal(0xBC), // kVK_ANSI_Comma -> VK_OEM_COMMA
        0x2C => MappedKey::normal(0xBF), // kVK_ANSI_Slash -> VK_OEM_2
        0x2F => MappedKey::normal(0xBE), // kVK_ANSI_Period -> VK_OEM_PERIOD
        0x32 => MappedKey::normal(0xC0), // kVK_ANSI_Grave -> VK_OEM_3
        0x0A => MappedKey::normal(0xE2), // kVK_ISO_Section -> VK_OEM_102

        // Whitespace, editing & control keys
        0x24 => MappedKey::normal(0x0D),   // kVK_Return -> VK_RETURN
        0x30 => MappedKey::normal(0x09),   // kVK_Tab -> VK_TAB
        0x31 => MappedKey::normal(0x20),   // kVK_Space -> VK_SPACE
        0x33 => MappedKey::normal(0x08),   // kVK_Delete (Backspace) -> VK_BACK
        0x35 => MappedKey::normal(0x1B),   // kVK_Escape -> VK_ESCAPE
        0x39 => MappedKey::normal(0x14),   // kVK_CapsLock -> VK_CAPITAL
        0x72 => MappedKey::extended(0x2D), // kVK_Help -> VK_INSERT
        0x73 => MappedKey::extended(0x24), // kVK_Home -> VK_HOME
        0x74 => MappedKey::extended(0x21), // kVK_PageUp -> VK_PRIOR
        0x75 => MappedKey::extended(0x2E), // kVK_ForwardDelete -> VK_DELETE
        0x77 => MappedKey::extended(0x23), // kVK_End -> VK_END
        0x79 => MappedKey::extended(0x22), // kVK_PageDown -> VK_NEXT
        0x6E => MappedKey::extended(0x5D), // kVK_ContextualMenu -> VK_APPS

        // Arrow keys (extended on Windows)
        0x7B => MappedKey::extended(0x25), // kVK_LeftArrow -> VK_LEFT
        0x7C => MappedKey::extended(0x27), // kVK_RightArrow -> VK_RIGHT
        0x7D => MappedKey::extended(0x28), // kVK_DownArrow -> VK_DOWN
        0x7E => MappedKey::extended(0x26), // kVK_UpArrow -> VK_UP

        // Modifiers
        0x37 => MappedKey::extended(0x5B), // kVK_Command -> VK_LWIN
        0x36 => MappedKey::extended(0x5C), // kVK_RightCommand -> VK_RWIN
        0x38 => MappedKey::normal(0xA0),   // kVK_Shift -> VK_LSHIFT
        0x3C => MappedKey::normal(0xA1),   // kVK_RightShift -> VK_RSHIFT
        0x3A => MappedKey::normal(0xA4),   // kVK_Option -> VK_LMENU (Left Alt)
        0x3D => MappedKey::extended(0xA5), // kVK_RightOption -> VK_RMENU (Right Alt)
        0x3B => MappedKey::normal(0xA2),   // kVK_Control -> VK_LCONTROL
        0x3E => MappedKey::extended(0xA3), // kVK_RightControl -> VK_RCONTROL

        // Function keys F1–F20
        0x7A => MappedKey::normal(0x70), // kVK_F1 -> VK_F1
        0x78 => MappedKey::normal(0x71), // kVK_F2 -> VK_F2
        0x63 => MappedKey::normal(0x72), // kVK_F3 -> VK_F3
        0x76 => MappedKey::normal(0x73), // kVK_F4 -> VK_F4
        0x60 => MappedKey::normal(0x74), // kVK_F5 -> VK_F5
        0x61 => MappedKey::normal(0x75), // kVK_F6 -> VK_F6
        0x62 => MappedKey::normal(0x76), // kVK_F7 -> VK_F7
        0x64 => MappedKey::normal(0x77), // kVK_F8 -> VK_F8
        0x65 => MappedKey::normal(0x78), // kVK_F9 -> VK_F9
        0x6D => MappedKey::normal(0x79), // kVK_F10 -> VK_F10
        0x67 => MappedKey::normal(0x7A), // kVK_F11 -> VK_F11
        0x6F => MappedKey::normal(0x7B), // kVK_F12 -> VK_F12
        0x69 => MappedKey::normal(0x7C), // kVK_F13 -> VK_F13 (also PrintScreen on some setups)
        0x6B => MappedKey::normal(0x7D), // kVK_F14 -> VK_F14
        0x71 => MappedKey::normal(0x7E), // kVK_F15 -> VK_F15
        0x6A => MappedKey::normal(0x7F), // kVK_F16 -> VK_F16
        0x40 => MappedKey::normal(0x80), // kVK_F17 -> VK_F17
        0x4F => MappedKey::normal(0x81), // kVK_F18 -> VK_F18
        0x50 => MappedKey::normal(0x82), // kVK_F19 -> VK_F19
        0x5A => MappedKey::normal(0x83), // kVK_F20 -> VK_F20

        // Numpad
        0x52 => MappedKey::normal(0x60), // kVK_ANSI_Keypad0 -> VK_NUMPAD0
        0x53 => MappedKey::normal(0x61), // kVK_ANSI_Keypad1 -> VK_NUMPAD1
        0x54 => MappedKey::normal(0x62), // kVK_ANSI_Keypad2 -> VK_NUMPAD2
        0x55 => MappedKey::normal(0x63), // kVK_ANSI_Keypad3 -> VK_NUMPAD3
        0x56 => MappedKey::normal(0x64), // kVK_ANSI_Keypad4 -> VK_NUMPAD4
        0x57 => MappedKey::normal(0x65), // kVK_ANSI_Keypad5 -> VK_NUMPAD5
        0x58 => MappedKey::normal(0x66), // kVK_ANSI_Keypad6 -> VK_NUMPAD6
        0x59 => MappedKey::normal(0x67), // kVK_ANSI_Keypad7 -> VK_NUMPAD7
        0x5B => MappedKey::normal(0x68), // kVK_ANSI_Keypad8 -> VK_NUMPAD8
        0x5C => MappedKey::normal(0x69), // kVK_ANSI_Keypad9 -> VK_NUMPAD9
        0x41 => MappedKey::normal(0x6E), // kVK_ANSI_KeypadDecimal -> VK_DECIMAL
        0x43 => MappedKey::normal(0x6A), // kVK_ANSI_KeypadMultiply -> VK_MULTIPLY
        0x45 => MappedKey::normal(0x6B), // kVK_ANSI_KeypadPlus -> VK_ADD
        0x47 => MappedKey::normal(0x90), // kVK_ANSI_KeypadClear -> VK_NUMLOCK
        0x4B => MappedKey::extended(0x6F), // kVK_ANSI_KeypadDivide -> VK_DIVIDE
        0x4C => MappedKey::extended(0x0D), // kVK_ANSI_KeypadEnter -> VK_RETURN (extended)
        0x4E => MappedKey::normal(0x6D), // kVK_ANSI_KeypadMinus -> VK_SUBTRACT
        0x51 => MappedKey::normal(0xBB), // kVK_ANSI_KeypadEquals -> VK_OEM_PLUS

        // Volume media keys
        0x48 => MappedKey::extended(0xAF), // kVK_VolumeUp -> VK_VOLUME_UP
        0x49 => MappedKey::extended(0xAE), // kVK_VolumeDown -> VK_VOLUME_DOWN
        0x4A => MappedKey::extended(0xAD), // kVK_Mute -> VK_VOLUME_MUTE

        _ => return None,
    };

    Some(mapped)
}

/// Maps a macOS virtual keycode and `NSEventModifierFlags` into `(vk_code, moonlight_modifiers)`.
pub fn map_macos_key_event(mac_keycode: u16, mac_modifiers: u64) -> Option<(i16, u8)> {
    let mapped = macos_keycode_to_vk(mac_keycode)?;
    let mut modifiers = mac_modifiers_to_moonlight(mac_modifiers);
    if mapped.extended {
        modifiers |= KEY_MODIFIER_EXTENDED;
    }
    Some((mapped.vk_code, modifiers))
}

/// Returns `true` when `(mac_keycode, mac_modifiers)` matches a local macOS system
/// Command shortcut (`Cmd+Tab`, `Cmd+Shift+Tab`, `Cmd+Space`, `Cmd+Q`, `Cmd+H`, `Cmd+M`)
/// that should be intercepted locally when pointer capture is not engaged.
pub fn is_macos_local_system_shortcut(mac_keycode: u16, mac_modifiers: u64) -> bool {
    if (mac_modifiers & MAC_MOD_COMMAND) == 0 {
        return false;
    }
    let has_ctrl = (mac_modifiers & MAC_MOD_CONTROL) != 0;
    let has_opt = (mac_modifiers & MAC_MOD_OPTION) != 0;
    let has_shift = (mac_modifiers & MAC_MOD_SHIFT) != 0;

    match mac_keycode {
        0x30 => !has_ctrl && !has_opt,                 // kVK_Tab: Cmd+Tab / Cmd+Shift+Tab
        0x31 => !has_ctrl && !has_shift,               // kVK_Space: Cmd+Space / Cmd+Opt+Space
        0x0C => !has_ctrl && !has_opt && !has_shift,   // kVK_ANSI_Q: Cmd+Q
        0x04 => !has_ctrl && !has_shift,               // kVK_ANSI_H: Cmd+H / Cmd+Opt+H
        0x2E => !has_ctrl && !has_shift,               // kVK_ANSI_M: Cmd+M / Cmd+Opt+M
        _ => false,
    }
}

/// Returns `true` when the `Cmd+Ctrl+Opt` pointer-capture escape chord is active.
pub fn is_macos_escape_chord(mac_modifiers: u64) -> bool {
    const ESCAPE_CHORD: u64 = MAC_MOD_COMMAND | MAC_MOD_CONTROL | MAC_MOD_OPTION;
    (mac_modifiers & ESCAPE_CHORD) == ESCAPE_CHORD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_macos_system_shortcuts_are_classified_accurately() {
        // Local macOS shortcuts intercepted when un-captured
        assert!(is_macos_local_system_shortcut(0x30, MAC_MOD_COMMAND)); // Cmd+Tab
        assert!(is_macos_local_system_shortcut(
            0x30,
            MAC_MOD_COMMAND | MAC_MOD_SHIFT
        )); // Cmd+Shift+Tab
        assert!(is_macos_local_system_shortcut(0x31, MAC_MOD_COMMAND)); // Cmd+Space
        assert!(is_macos_local_system_shortcut(
            0x31,
            MAC_MOD_COMMAND | MAC_MOD_OPTION
        )); // Cmd+Opt+Space
        assert!(is_macos_local_system_shortcut(0x0C, MAC_MOD_COMMAND)); // Cmd+Q
        assert!(is_macos_local_system_shortcut(0x04, MAC_MOD_COMMAND)); // Cmd+H
        assert!(is_macos_local_system_shortcut(0x2E, MAC_MOD_COMMAND)); // Cmd+M

        // Remote Win+Key shortcuts must NOT be treated as local shortcuts
        assert!(!is_macos_local_system_shortcut(0x0E, MAC_MOD_COMMAND)); // Cmd+E (Explorer)
        assert!(!is_macos_local_system_shortcut(0x0F, MAC_MOD_COMMAND)); // Cmd+R (Run)
        assert!(!is_macos_local_system_shortcut(0x02, MAC_MOD_COMMAND)); // Cmd+D (Desktop)
        assert!(!is_macos_local_system_shortcut(0x25, MAC_MOD_COMMAND)); // Cmd+L (Lock)
        assert!(!is_macos_local_system_shortcut(
            0x01,
            MAC_MOD_COMMAND | MAC_MOD_SHIFT
        )); // Cmd+Shift+S

        // Non-Command chords must NOT match
        assert!(!is_macos_local_system_shortcut(0x30, MAC_MOD_OPTION)); // Alt+Tab
        assert!(!is_macos_local_system_shortcut(0x0C, MAC_MOD_CONTROL)); // Ctrl+Q
        assert!(!is_macos_local_system_shortcut(
            0x30,
            MAC_MOD_COMMAND | MAC_MOD_CONTROL
        ));
    }

    #[test]
    fn escape_chord_and_capslock_mapping_match_windows_expectations() {
        assert!(is_macos_escape_chord(
            MAC_MOD_COMMAND | MAC_MOD_CONTROL | MAC_MOD_OPTION
        ));
        assert!(is_macos_escape_chord(
            MAC_MOD_COMMAND | MAC_MOD_CONTROL | MAC_MOD_OPTION | MAC_MOD_SHIFT
        ));
        assert!(!is_macos_escape_chord(MAC_MOD_COMMAND | MAC_MOD_CONTROL));
        assert!(!is_macos_escape_chord(MAC_MOD_COMMAND | MAC_MOD_OPTION));

        // CapsLock -> VK_CAPITAL (0x14), non-extended
        let (vk, mods) = map_macos_key_event(0x39, 0).expect("CapsLock should map");
        assert_eq!(vk, 0x14);
        assert_eq!(mods, 0);
    }
}
