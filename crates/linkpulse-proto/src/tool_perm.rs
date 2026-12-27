use serde::{Deserialize, Serialize};

use crate::{BusStreamKind, LinkPulsePermission};

/// Independent host-side tool permissions evaluated strictly by the ordinary-user LinkPulse host.
///
/// All tool permissions default to `false` (least privilege) and MUST NEVER piggyback on
/// Apollo's `server_cmd` permission bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ToolPermission {
    #[serde(default)]
    pub clipboard_read: bool,
    #[serde(default)]
    pub clipboard_write: bool,
    #[serde(default)]
    pub file_upload: bool,
    #[serde(default)]
    pub file_download: bool,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub port_mapping: bool,
}

impl ToolPermission {
    /// Returns the least-privilege baseline with all tool permissions disabled.
    pub const fn none() -> Self {
        Self {
            clipboard_read: false,
            clipboard_write: false,
            file_upload: false,
            file_download: false,
            terminal: false,
            port_mapping: false,
        }
    }

    /// Returns a permission set with all six tools enabled (explicit user opt-in only).
    pub const fn all_enabled() -> Self {
        Self {
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: true,
            terminal: true,
            port_mapping: true,
        }
    }

    /// Computes the permission intersection (`self ∩ other`) used for host-side authorization.
    pub const fn intersect(&self, other: &Self) -> Self {
        Self {
            clipboard_read: self.clipboard_read && other.clipboard_read,
            clipboard_write: self.clipboard_write && other.clipboard_write,
            file_upload: self.file_upload && other.file_upload,
            file_download: self.file_download && other.file_download,
            terminal: self.terminal && other.terminal,
            port_mapping: self.port_mapping && other.port_mapping,
        }
    }

    /// Returns `true` if at least one tool capability is enabled.
    pub const fn has_any(&self) -> bool {
        self.clipboard_read
            || self.clipboard_write
            || self.file_upload
            || self.file_download
            || self.terminal
            || self.port_mapping
    }

    /// Checks whether a logical `:48191` host bus stream is permitted by this tool set.
    pub const fn allows_stream(&self, kind: BusStreamKind) -> bool {
        match kind {
            BusStreamKind::Control | BusStreamKind::Events => true,
            BusStreamKind::Terminal => self.terminal,
            BusStreamKind::Forward => self.port_mapping,
            BusStreamKind::Transfer => self.file_upload || self.file_download,
            BusStreamKind::Clipboard => self.clipboard_read || self.clipboard_write,
        }
    }
}

/// Unified Layer-4 LinkPulse session permission model separating media view/input from
/// ordinary-user host tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionPermission {
    #[serde(default)]
    pub view: bool,
    #[serde(default)]
    pub input: bool,
    #[serde(default)]
    pub tools: ToolPermission,
}

impl Default for SessionPermission {
    /// Fail-closed default: view-only with all input and tool permissions disabled.
    fn default() -> Self {
        Self::view_only()
    }
}

impl SessionPermission {
    /// Deny-all permission baseline (used for rest-parking or revoked states).
    pub const fn deny_all() -> Self {
        Self {
            view: false,
            input: false,
            tools: ToolPermission::none(),
        }
    }

    /// View-only streaming with input and all tools disabled.
    pub const fn view_only() -> Self {
        Self {
            view: true,
            input: false,
            tools: ToolPermission::none(),
        }
    }

    /// Default remote-control baseline (view + input, all tools disabled until explicitly granted).
    pub const fn control_only() -> Self {
        Self {
            view: true,
            input: true,
            tools: ToolPermission::none(),
        }
    }

    /// Tool-only session scope with zero media video/input surface (`view = false, input = false`).
    pub const fn tools_only(tools: ToolPermission) -> Self {
        Self {
            view: false,
            input: false,
            tools,
        }
    }

    /// Resolves effective requested permissions while keeping tool-only scope independent of
    /// media `view_only` mode:
    /// - If `requested` is `Some(perm)`, `view_only == true` clears ONLY `perm.input` (never
    ///   clobbering `perm.tools`), and `!perm.view` also implies `perm.input = false`.
    /// - If `requested` is `None`, legacy `view_only == true` maps to `Self::view_only()` and
    ///   `false` maps to `Self::control_only()`.
    /// - Returns `None` if neither media viewing nor any tool permission is requested.
    pub const fn resolve_requested(view_only: bool, requested: Option<Self>) -> Option<Self> {
        match requested {
            None => Some(if view_only {
                Self::view_only()
            } else {
                Self::control_only()
            }),
            Some(mut perm) => {
                if view_only || !perm.view {
                    perm.input = false;
                }
                if !perm.view && !perm.tools.has_any() {
                    None
                } else {
                    Some(perm)
                }
            }
        }
    }

    /// Computes the permission intersection (`requested ∩ trust_cap ∩ grant_scope`).
    pub const fn intersect(&self, other: &Self) -> Self {
        Self {
            view: self.view && other.view,
            input: self.input && other.input,
            tools: self.tools.intersect(&other.tools),
        }
    }

    /// Maps only the media view/input surface onto `LinkPulsePermission` for Apollo/Sunshine.
    ///
    /// Never enables `server_cmd` or engine-side `file_transfer`—all tools are executed by the
    /// ordinary-user LinkPulse host over `:48191`.
    pub const fn to_media_permission(&self) -> LinkPulsePermission {
        LinkPulsePermission {
            view: self.view,
            list_apps: self.view,
            launch: self.view,
            input_mouse: self.view && self.input,
            input_keyboard: self.view && self.input,
            input_touch: self.view && self.input,
            input_pen: self.view && self.input,
            input_controller: self.view && self.input,
            clipboard_read: false,
            clipboard_write: false,
            file_transfer: false,
            server_cmd: false,
        }
    }

    /// Projects a legacy [`LinkPulsePermission`] into [`SessionPermission`] without escalating
    /// `terminal` or `port_mapping` from `server_cmd`.
    pub const fn from_legacy_fail_closed(legacy: &LinkPulsePermission) -> Self {
        Self {
            view: legacy.view,
            input: legacy.view && legacy.has_any_input(),
            tools: ToolPermission {
                clipboard_read: legacy.clipboard_read,
                clipboard_write: legacy.clipboard_write,
                file_upload: false,
                file_download: false,
                terminal: false,
                port_mapping: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_permission_defaults_all_disabled() {
        let tools = ToolPermission::default();
        assert!(!tools.has_any());
        assert!(!tools.terminal);
        assert!(!tools.port_mapping);
        assert!(!tools.file_upload);
        assert!(!tools.file_download);
        assert!(!tools.clipboard_read);
        assert!(!tools.clipboard_write);
        assert!(tools.allows_stream(BusStreamKind::Control));
        assert!(tools.allows_stream(BusStreamKind::Events));
        assert!(!tools.allows_stream(BusStreamKind::Terminal));
        assert!(!tools.allows_stream(BusStreamKind::Forward));
        assert!(!tools.allows_stream(BusStreamKind::Transfer));
        assert!(!tools.allows_stream(BusStreamKind::Clipboard));
    }

    #[test]
    fn media_mapping_never_sets_server_cmd_or_engine_file_transfer() {
        let perm = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission::all_enabled(),
        };
        let media = perm.to_media_permission();
        assert!(media.view && media.launch && media.input_mouse && media.input_keyboard);
        assert!(!media.server_cmd);
        assert!(!media.file_transfer);
        assert!(!media.clipboard_read && !media.clipboard_write);
    }

    #[test]
    fn legacy_server_cmd_never_escalates_terminal_or_port_mapping() {
        let legacy = LinkPulsePermission::full_control();
        let projected = SessionPermission::from_legacy_fail_closed(&legacy);
        assert!(projected.view && projected.input);
        assert!(!projected.tools.terminal);
        assert!(!projected.tools.port_mapping);
        assert!(!projected.tools.file_upload);
        assert!(!projected.tools.file_download);
    }
}
