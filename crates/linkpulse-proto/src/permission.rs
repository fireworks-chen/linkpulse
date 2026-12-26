use serde::{Deserialize, Serialize};

/// Exact Apollo `crypto::PERM` bit offsets (aligned with Apollo `src/crypto.h` and Plan 00 §4.3).
pub mod apollo_perm_bits {
    pub const CONTROLLER: u32 = 1 << 8;
    pub const TOUCH: u32 = 1 << 9;
    pub const PEN: u32 = 1 << 10;
    pub const MOUSE: u32 = 1 << 11;
    pub const KEYBOARD: u32 = 1 << 12;

    pub const CLIPBOARD_SET: u32 = 1 << 16;
    pub const CLIPBOARD_READ: u32 = 1 << 17;
    pub const FILE_UPLOAD: u32 = 1 << 18;
    pub const FILE_DOWNLOAD: u32 = 1 << 19;
    pub const SERVER_CMD: u32 = 1 << 20;

    pub const LIST: u32 = 1 << 24;
    pub const VIEW: u32 = 1 << 25;
    pub const LAUNCH: u32 = 1 << 26;
}

/// High-level permission presets exposed in the LinkPulse UI and pairing flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPreset {
    /// Full remote control (default for user's own devices).
    #[default]
    FullControl,
    /// View-only streaming with kernel/engine-level input and clipboard disabled.
    ViewOnly,
    /// Fine-grained custom permission set.
    Custom,
}

/// Cross-platform client permission matrix mapped 1:1 with Apollo `crypto::PERM` bit flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LinkPulsePermission {
    pub view: bool,
    pub list_apps: bool,
    pub launch: bool,
    pub input_mouse: bool,
    pub input_keyboard: bool,
    pub input_touch: bool,
    pub input_pen: bool,
    pub input_controller: bool,
    pub clipboard_read: bool,
    pub clipboard_write: bool,
    pub file_transfer: bool,
    pub server_cmd: bool,
}

impl Default for LinkPulsePermission {
    fn default() -> Self {
        Self::from_preset(PermissionPreset::FullControl)
    }
}

impl LinkPulsePermission {
    /// Full control permissions (video, app listing/launch, all input devices, clipboard,
    /// file transfer, and server commands).
    pub const fn full_control() -> Self {
        Self {
            view: true,
            list_apps: true,
            launch: true,
            input_mouse: true,
            input_keyboard: true,
            input_touch: true,
            input_pen: true,
            input_controller: true,
            clipboard_read: true,
            clipboard_write: true,
            file_transfer: true,
            server_cmd: true,
        }
    }

    /// Strict view-only permissions (allows viewing and launching/attaching to the desktop
    /// stream, while blocking all input, clipboard, file transfer, and server commands).
    pub const fn view_only() -> Self {
        Self {
            view: true,
            list_apps: true,
            launch: true,
            input_mouse: false,
            input_keyboard: false,
            input_touch: false,
            input_pen: false,
            input_controller: false,
            clipboard_read: false,
            clipboard_write: false,
            file_transfer: false,
            server_cmd: false,
        }
    }

    /// Builds a permission set from a [`PermissionPreset`].
    ///
    /// For [`PermissionPreset::Custom`], returns the least-privilege [`Self::view_only`]
    /// baseline for the caller to customize.
    pub const fn from_preset(preset: PermissionPreset) -> Self {
        match preset {
            PermissionPreset::FullControl => Self::full_control(),
            PermissionPreset::ViewOnly | PermissionPreset::Custom => Self::view_only(),
        }
    }

    /// Classifies this permission matrix back into a [`PermissionPreset`].
    pub const fn preset(&self) -> PermissionPreset {
        let full = Self::full_control();
        let vo = Self::view_only();
        if self.view == full.view
            && self.list_apps == full.list_apps
            && self.launch == full.launch
            && self.input_mouse == full.input_mouse
            && self.input_keyboard == full.input_keyboard
            && self.input_touch == full.input_touch
            && self.input_pen == full.input_pen
            && self.input_controller == full.input_controller
            && self.clipboard_read == full.clipboard_read
            && self.clipboard_write == full.clipboard_write
            && self.file_transfer == full.file_transfer
            && self.server_cmd == full.server_cmd
        {
            PermissionPreset::FullControl
        } else if self.view == vo.view
            && self.list_apps == vo.list_apps
            && self.launch == vo.launch
            && self.input_mouse == vo.input_mouse
            && self.input_keyboard == vo.input_keyboard
            && self.input_touch == vo.input_touch
            && self.input_pen == vo.input_pen
            && self.input_controller == vo.input_controller
            && self.clipboard_read == vo.clipboard_read
            && self.clipboard_write == vo.clipboard_write
            && self.file_transfer == vo.file_transfer
            && self.server_cmd == vo.server_cmd
        {
            PermissionPreset::ViewOnly
        } else {
            PermissionPreset::Custom
        }
    }

    /// Returns `true` if any remote input channel (mouse, keyboard, touch, pen, controller) is enabled.
    pub const fn has_any_input(&self) -> bool {
        self.input_mouse
            || self.input_keyboard
            || self.input_touch
            || self.input_pen
            || self.input_controller
    }

    /// Returns `true` when viewing is allowed and all input, clipboard, file transfer,
    /// and server command capabilities are disabled.
    pub const fn is_view_only(&self) -> bool {
        self.view
            && !self.has_any_input()
            && !self.clipboard_read
            && !self.clipboard_write
            && !self.file_transfer
            && !self.server_cmd
    }

    /// Encodes this permission matrix into Apollo's `crypto::PERM` `u32` bitmask.
    pub const fn to_apollo_bits(&self) -> u32 {
        let mut bits = 0u32;
        if self.input_controller {
            bits |= apollo_perm_bits::CONTROLLER;
        }
        if self.input_touch {
            bits |= apollo_perm_bits::TOUCH;
        }
        if self.input_pen {
            bits |= apollo_perm_bits::PEN;
        }
        if self.input_mouse {
            bits |= apollo_perm_bits::MOUSE;
        }
        if self.input_keyboard {
            bits |= apollo_perm_bits::KEYBOARD;
        }
        if self.clipboard_write {
            bits |= apollo_perm_bits::CLIPBOARD_SET;
        }
        if self.clipboard_read {
            bits |= apollo_perm_bits::CLIPBOARD_READ;
        }
        if self.file_transfer {
            bits |= apollo_perm_bits::FILE_UPLOAD | apollo_perm_bits::FILE_DOWNLOAD;
        }
        if self.server_cmd {
            bits |= apollo_perm_bits::SERVER_CMD;
        }
        if self.list_apps {
            bits |= apollo_perm_bits::LIST;
        }
        if self.view {
            bits |= apollo_perm_bits::VIEW;
        }
        if self.launch {
            bits |= apollo_perm_bits::LAUNCH;
        }
        bits
    }

    /// Decodes an Apollo `crypto::PERM` `u32` bitmask into a [`LinkPulsePermission`].
    pub const fn from_apollo_bits(bits: u32) -> Self {
        Self {
            view: (bits & apollo_perm_bits::VIEW) != 0,
            list_apps: (bits & apollo_perm_bits::LIST) != 0,
            launch: (bits & apollo_perm_bits::LAUNCH) != 0,
            input_mouse: (bits & apollo_perm_bits::MOUSE) != 0,
            input_keyboard: (bits & apollo_perm_bits::KEYBOARD) != 0,
            input_touch: (bits & apollo_perm_bits::TOUCH) != 0,
            input_pen: (bits & apollo_perm_bits::PEN) != 0,
            input_controller: (bits & apollo_perm_bits::CONTROLLER) != 0,
            clipboard_read: (bits & apollo_perm_bits::CLIPBOARD_READ) != 0,
            clipboard_write: (bits & apollo_perm_bits::CLIPBOARD_SET) != 0,
            file_transfer: (bits
                & (apollo_perm_bits::FILE_UPLOAD | apollo_perm_bits::FILE_DOWNLOAD))
                != 0,
            server_cmd: (bits & apollo_perm_bits::SERVER_CMD) != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apollo_bit_offsets_match_spec() {
        assert_eq!(apollo_perm_bits::CONTROLLER, 1 << 8);
        assert_eq!(apollo_perm_bits::TOUCH, 1 << 9);
        assert_eq!(apollo_perm_bits::PEN, 1 << 10);
        assert_eq!(apollo_perm_bits::MOUSE, 1 << 11);
        assert_eq!(apollo_perm_bits::KEYBOARD, 1 << 12);
        assert_eq!(apollo_perm_bits::CLIPBOARD_SET, 1 << 16);
        assert_eq!(apollo_perm_bits::CLIPBOARD_READ, 1 << 17);
        assert_eq!(apollo_perm_bits::FILE_UPLOAD, 1 << 18);
        assert_eq!(apollo_perm_bits::FILE_DOWNLOAD, 1 << 19);
        assert_eq!(apollo_perm_bits::SERVER_CMD, 1 << 20);
        assert_eq!(apollo_perm_bits::LIST, 1 << 24);
        assert_eq!(apollo_perm_bits::VIEW, 1 << 25);
        assert_eq!(apollo_perm_bits::LAUNCH, 1 << 26);
    }

    #[test]
    fn full_control_and_view_only_roundtrip() {
        let full = LinkPulsePermission::from_preset(PermissionPreset::FullControl);
        assert!(!full.is_view_only());
        assert!(full.has_any_input());
        assert_eq!(full.preset(), PermissionPreset::FullControl);
        let full_bits = full.to_apollo_bits();
        assert_eq!(LinkPulsePermission::from_apollo_bits(full_bits), full);

        let vo = LinkPulsePermission::from_preset(PermissionPreset::ViewOnly);
        assert!(vo.is_view_only());
        assert!(!vo.has_any_input());
        assert_eq!(vo.preset(), PermissionPreset::ViewOnly);
        let vo_bits = vo.to_apollo_bits();
        assert_eq!(
            vo_bits,
            apollo_perm_bits::VIEW | apollo_perm_bits::LIST | apollo_perm_bits::LAUNCH
        );
        assert_eq!(LinkPulsePermission::from_apollo_bits(vo_bits), vo);
    }

    #[test]
    fn apollo_second_device_default_trap_is_detected_as_view_only() {
        // Apollo assigns only `view | list` (without `launch` or input) to the 2nd paired client.
        let apollo_default = apollo_perm_bits::VIEW | apollo_perm_bits::LIST;
        let parsed = LinkPulsePermission::from_apollo_bits(apollo_default);
        assert!(parsed.view);
        assert!(parsed.list_apps);
        assert!(!parsed.launch);
        assert!(parsed.is_view_only());
        assert_eq!(parsed.preset(), PermissionPreset::Custom);
    }

    #[test]
    fn individual_bits_roundtrip_accurately() {
        let custom = LinkPulsePermission {
            view: true,
            list_apps: true,
            launch: true,
            input_mouse: true,
            input_keyboard: false,
            input_touch: true,
            input_pen: false,
            input_controller: true,
            clipboard_read: true,
            clipboard_write: false,
            file_transfer: true,
            server_cmd: false,
        };
        assert!(!custom.is_view_only());
        assert_eq!(custom.preset(), PermissionPreset::Custom);
        let bits = custom.to_apollo_bits();
        assert_eq!(
            bits,
            apollo_perm_bits::VIEW
                | apollo_perm_bits::LIST
                | apollo_perm_bits::LAUNCH
                | apollo_perm_bits::MOUSE
                | apollo_perm_bits::TOUCH
                | apollo_perm_bits::CONTROLLER
                | apollo_perm_bits::CLIPBOARD_READ
                | apollo_perm_bits::FILE_UPLOAD
                | apollo_perm_bits::FILE_DOWNLOAD
        );
        assert_eq!(LinkPulsePermission::from_apollo_bits(bits), custom);
    }

    #[test]
    fn serde_roundtrip_preset_and_permission() {
        let perm = LinkPulsePermission::from_preset(PermissionPreset::ViewOnly);
        let json = serde_json::to_string(&perm).expect("serialize permission");
        let back: LinkPulsePermission = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, perm);

        assert_eq!(
            serde_json::to_string(&PermissionPreset::FullControl).unwrap(),
            "\"full_control\""
        );
        assert_eq!(
            serde_json::to_string(&PermissionPreset::ViewOnly).unwrap(),
            "\"view_only\""
        );
    }
}
