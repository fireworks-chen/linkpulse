//! Dedicated Win32 UI thread for the native LinkPulse GPU streaming window.
//!
//! Responsibilities:
//! - Sets `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` and handles live `WM_DPICHANGED` (preserving
//!   borderless fullscreen monitor lock).
//! - Eliminates the Win32 OS titlebar via `WM_NCCALCSIZE` while preserving `WS_OVERLAPPEDWINDOW`
//!   (`WS_CAPTION | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX`) + `WM_NCHITTEST`
//!   (`HTCAPTION` / `HTTOP*`) + DWM frame extension & rounded corners so the single 34px UU
//!   Direct2D top bar provides native drag, double-click maximize/restore, Aero Snap, Win+Arrow
//!   snap, resize borders, drop shadow, and maximized monitor-work-area inset with zero double bar.
//! - Runs an input-prioritized Win32 message loop (`drain_priority_input_messages` ahead of
//!   `WM_APP_PRESENT`) with `RefCell<WindowRuntime>` + deferred `PostActions` eliminating all
//!   re-entrant `&mut` aliasing and `WM_NCDESTROY` UAF hazards.
//! - Implements flicker-free Borderless Fullscreen toggling (preserves DWM DirectFlip).
//! - Owns `D3d11Renderer` (and its Direct2D 1.1 same-SwapChain HUD) + `Win32InputManager`.
//! - Auto-hides the local OS cursor over the active remote video canvas (restoring immediately on
//!   HUD hover, letterbox margins, focus loss, leave, or view-only mode).
//! - Drives a 60 Hz `WM_TIMER` ONLY while the HUD is visible/animating and caps absolute pointer
//!   moves to ~125 Hz (coalescing consecutive `WM_MOUSEMOVE` messages without crossing clicks).
//! - Rebuilds the D3D11 renderer on `DXGI_ERROR_DEVICE_REMOVED/RESET` and publishes the new
//!   device generation so the video decoder automatically requests a fresh IDR keyframe.

use std::cell::RefCell;
use std::ffi::{c_void, OsString};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use windows::core::{w, BOOL, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMWINDOWATTRIBUTE,
    DWMWA_USE_IMMERSIVE_DARK_MODE,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, EndPaint, EnumDisplaySettingsW, GetMonitorInfoW, MonitorFromPoint,
    MonitorFromRect, MonitorFromWindow, ScreenToClient, UpdateWindow, DEVMODEW,
    ENUM_CURRENT_SETTINGS, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows::Win32::Media::{timeBeginPeriod, timeEndPeriod, TIMERR_NOERROR};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForMonitor, GetDpiForWindow, GetSystemMetricsForDpi,
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VK_CONTROL, VK_F, VK_G, VK_MENU, VK_SHIFT,
};
use windows::Win32::UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetClientRect, GetCursorPos, GetForegroundWindow, GetMenuItemCount,
    GetMessageW, GetWindowLongPtrW, GetWindowLongW, GetWindowPlacement, GetWindowRect, IsZoomed,
    KillTimer, LoadCursorW, LoadImageW, PeekMessageW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowLongW,
    SetWindowPlacement, SetWindowPos, ShowWindow, TrackPopupMenuEx, TranslateMessage, CS_HREDRAW,
    CS_OWNDC, CS_VREDRAW, GWLP_USERDATA, GWL_EXSTYLE, GWL_STYLE, HCURSOR, HICON, HMENU, HTCAPTION,
    HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, IDC_ARROW, IDC_HAND, IMAGE_ICON,
    LR_DEFAULTSIZE, LR_SHARED, MENU_ITEM_FLAGS, MF_CHECKED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MF_UNCHECKED, MINMAXINFO, MSG, NCCALCSIZE_PARAMS, PM_NOREMOVE, PM_REMOVE, SET_WINDOW_POS_FLAGS,
    SIZE_MAXIMIZED, SIZE_MINIMIZED, SM_CXPADDEDBORDER, SM_CYSIZEFRAME, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, SW_MAXIMIZE,
    SW_MINIMIZE, SW_RESTORE, SW_SHOW, TPM_LEFTALIGN, TPM_LEFTBUTTON, TPM_RETURNCMD, TPM_RIGHTALIGN,
    TPM_TOPALIGN, WA_INACTIVE, WINDOWPLACEMENT, WINDOW_EX_STYLE, WM_ACTIVATE, WM_APP,
    WM_CANCELMODE, WM_CAPTURECHANGED, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_DROPFILES,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_INPUT, WM_KEYDOWN, WM_KEYFIRST, WM_KEYLAST, WM_KEYUP,
    WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEFIRST,
    WM_MOUSEHWHEEL, WM_MOUSELAST, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_MOVE, WM_NCCALCSIZE,
    WM_NCDESTROY, WM_NCHITTEST, WM_NCLBUTTONDOWN, WM_NCMOUSEMOVE, WM_NULL, WM_PAINT, WM_QUIT,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_SETFOCUS, WM_SIZE, WM_SYSKEYDOWN, WM_SYSKEYUP,
    WM_TIMER, WM_XBUTTONDOWN, WM_XBUTTONUP, WNDCLASSEXW, WS_CAPTION, WS_OVERLAPPEDWINDOW, WS_POPUP,
    WS_VISIBLE, XBUTTON1,
};

use crate::geometry::{map_view_point_to_video, MappedVideoPoint};
use crate::sys_windows::d3d11::{
    D3d11Renderer, DecodedVideoFrame, PresentOutcome, SendD3d11Device,
};
use crate::sys_windows::hud_d2d::{
    compute_top_bar_offset_px, FloatingBallLayout, HudButton, HudHoverController, HudLayout,
    HudPopoverKind, HudRenderState, PopoverLayout, WIN_FPS_PRESETS, WIN_RES_PRESETS,
};
use crate::sys_windows::input_raw::{
    is_wm_key_repeat, normalize_wheel_delta, KeyChordAction, Win32InputManager,
    WM_APP_DRAIN_KEY_HOOK, WM_APP_ESCAPE_CHORD, WM_APP_TOGGLE_FLOATING_BALL,
    WM_APP_TOGGLE_FULLSCREEN, WM_APP_TOGGLE_MOUSE_LOCK,
};
use crate::{
    CodecPreference, ColorMode, NativePlayerConfig, NativePlayerError, NativeStreamState,
    PlayerControlEvent, PlayerInputEvent, PrivacyScreenMode, ResolutionMode, StreamQualityMode,
    MOUSE_BUTTON_LEFT, MOUSE_BUTTON_MIDDLE, MOUSE_BUTTON_RIGHT, MOUSE_BUTTON_X1, MOUSE_BUTTON_X2,
};

/// Custom window messages posted asynchronously from other threads to the Win32 UI thread.
pub const WM_APP_PRESENT: u32 = WM_APP + 1;
pub const WM_APP_TELEMETRY: u32 = WM_APP + 2;
pub const WM_APP_SYNC_STATE: u32 = WM_APP + 3;
pub const WM_APP_CLOSE: u32 = WM_APP + 4;

const HUD_TIMER_ID: usize = 1;
const HUD_TIMER_INTERVAL_MS: u32 = 16; // ~60 Hz fullscreen HUD fade animation
const CLOCK_TIMER_ID: usize = 2;
const CLOCK_TIMER_INTERVAL_MS: u32 = 1000; // 1 Hz elapsed duration refresh when overlay is visible
const WM_MOUSELEAVE: u32 = 0x02A3;

// Native Win32 cascading `控制中心` popup menu command IDs (1:1 UU/macOS hierarchy, zero VIP/限免 items).
pub const MENU_CMD_DISPLAY_INFO: u32 = 1001;
pub const MENU_CMD_CYCLE_QUALITY: u32 = 1002;
pub const MENU_CMD_TOGGLE_FULLSCREEN: u32 = 1003;
pub const MENU_CMD_TOGGLE_AUDIO: u32 = 1004;
pub const MENU_CMD_TOGGLE_VIEW_ONLY: u32 = 1005;
pub const MENU_CMD_SEND_CTRL_ALT_DEL: u32 = 1006;
pub const MENU_CMD_TOGGLE_MOUSE_LOCK: u32 = 1007;
pub const MENU_CMD_TOGGLE_SHOW_STATS: u32 = 1008;
pub const MENU_CMD_DISCONNECT: u32 = 1009;
pub const MENU_CMD_TOGGLE_VIRTUAL_DISPLAY: u32 = 1010;
pub const MENU_CMD_TOGGLE_HIDE_FLOATING_BALL: u32 = 1011;
pub const MENU_CMD_OPEN_FILE_TRANSFER: u32 = 1012;
pub const MENU_CMD_OPEN_TERMINAL: u32 = 1013;
pub const MENU_CMD_OPEN_PORT_FORWARDING: u32 = 1014;
pub const MENU_CMD_RES_FOLLOW_CONTROLLER: u32 = 1020;
pub const MENU_CMD_RES_FOLLOW_HOST: u32 = 1021;
pub const MENU_CMD_RES_CUSTOM_BASE: u32 = 1030; // + 0..WIN_RES_PRESETS.len()
pub const MENU_CMD_QUALITY_BASE: u32 = 1050; // + 0..=5 (Auto..Original)
pub const MENU_CMD_BITRATE_DISABLE_CUSTOM: u32 = 1060;
pub const MENU_CMD_BITRATE_MBPS_BASE: u32 = 1061; // + 0..WIN_BITRATE_PRESETS_MBPS.len()
pub const MENU_CMD_FPS_BASE: u32 = 1080; // + 0..WIN_FPS_PRESETS.len()
pub const MENU_CMD_COLOR_BASE: u32 = 1090; // + 0..=2 (420 / 444 / HDR10)
pub const MENU_CMD_CODEC_BASE: u32 = 1100; // + 0..=3 (Auto / H264 / HEVC / AV1)
pub const MENU_CMD_PRIVACY_BASE: u32 = 1110; // + 0..=2 (Off / Blank / CloseDisplay)
pub const MENU_CMD_TOGGLE_HOST_MUTED: u32 = 1120;
pub const MENU_CMD_TOGGLE_AUTO_LOCK: u32 = 1121;

pub const WIN_BITRATE_PRESETS_MBPS: &[u32] = &[5, 10, 20, 35, 50, 80, 100, 120, 150];

/// Actionable commands returned from the native Win32 cascading `控制中心` popup menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCenterCommand {
    CycleQuality,
    ToggleFullscreen,
    ToggleAudio,
    ToggleViewOnly,
    SendCtrlAltDel,
    ToggleMouseLock,
    ToggleShowStats,
    ToggleVirtualDisplay,
    ToggleHideFloatingBall,
    OpenFileTransfer,
    OpenTerminal,
    OpenPortForwarding,
    Disconnect,
    SetResolution {
        mode: ResolutionMode,
        width: u32,
        height: u32,
    },
    SetQualityMode(StreamQualityMode),
    SetBitrate {
        custom: bool,
        bitrate_kbps: u32,
    },
    SetFps(u32),
    SetColorMode(ColorMode),
    SetCodecPreference(CodecPreference),
    SetPrivacyMode(PrivacyScreenMode),
    ToggleHostMuted,
    ToggleAutoLock,
}

impl ControlCenterCommand {
    /// Maps a Win32 `TrackPopupMenuEx(TPM_RETURNCMD)` command ID to its typed action.
    /// Returns `None` for cancelled menus (`0`), display-info readouts, or unknown IDs.
    pub fn from_menu_id(cmd_id: u32) -> Option<Self> {
        match cmd_id {
            MENU_CMD_CYCLE_QUALITY => Some(Self::CycleQuality),
            MENU_CMD_TOGGLE_FULLSCREEN => Some(Self::ToggleFullscreen),
            MENU_CMD_TOGGLE_AUDIO => Some(Self::ToggleAudio),
            MENU_CMD_TOGGLE_VIEW_ONLY => Some(Self::ToggleViewOnly),
            MENU_CMD_SEND_CTRL_ALT_DEL => Some(Self::SendCtrlAltDel),
            MENU_CMD_TOGGLE_MOUSE_LOCK => Some(Self::ToggleMouseLock),
            MENU_CMD_TOGGLE_SHOW_STATS => Some(Self::ToggleShowStats),
            MENU_CMD_TOGGLE_VIRTUAL_DISPLAY => Some(Self::ToggleVirtualDisplay),
            MENU_CMD_TOGGLE_HIDE_FLOATING_BALL => Some(Self::ToggleHideFloatingBall),
            MENU_CMD_OPEN_FILE_TRANSFER => Some(Self::OpenFileTransfer),
            MENU_CMD_OPEN_TERMINAL => Some(Self::OpenTerminal),
            MENU_CMD_OPEN_PORT_FORWARDING => Some(Self::OpenPortForwarding),
            MENU_CMD_DISCONNECT => Some(Self::Disconnect),
            MENU_CMD_RES_FOLLOW_CONTROLLER => Some(Self::SetResolution {
                mode: ResolutionMode::FollowController,
                width: 0,
                height: 0,
            }),
            MENU_CMD_RES_FOLLOW_HOST => Some(Self::SetResolution {
                mode: ResolutionMode::FollowHost,
                width: 0,
                height: 0,
            }),
            MENU_CMD_BITRATE_DISABLE_CUSTOM => Some(Self::SetBitrate {
                custom: false,
                bitrate_kbps: 0,
            }),
            MENU_CMD_TOGGLE_HOST_MUTED => Some(Self::ToggleHostMuted),
            MENU_CMD_TOGGLE_AUTO_LOCK => Some(Self::ToggleAutoLock),
            id if id >= MENU_CMD_RES_CUSTOM_BASE
                && ((id - MENU_CMD_RES_CUSTOM_BASE) as usize) < WIN_RES_PRESETS.len() =>
            {
                let (w, h, _) = WIN_RES_PRESETS[(id - MENU_CMD_RES_CUSTOM_BASE) as usize];
                Some(Self::SetResolution {
                    mode: ResolutionMode::Custom,
                    width: w,
                    height: h,
                })
            }
            id if (MENU_CMD_QUALITY_BASE..=MENU_CMD_QUALITY_BASE + 5).contains(&id) => {
                Some(Self::SetQualityMode(StreamQualityMode::from_u32(
                    id - MENU_CMD_QUALITY_BASE,
                )))
            }
            id if id >= MENU_CMD_BITRATE_MBPS_BASE
                && ((id - MENU_CMD_BITRATE_MBPS_BASE) as usize)
                    < WIN_BITRATE_PRESETS_MBPS.len() =>
            {
                let mbps = WIN_BITRATE_PRESETS_MBPS[(id - MENU_CMD_BITRATE_MBPS_BASE) as usize];
                Some(Self::SetBitrate {
                    custom: true,
                    bitrate_kbps: mbps * 1000,
                })
            }
            id if id >= MENU_CMD_FPS_BASE
                && ((id - MENU_CMD_FPS_BASE) as usize) < WIN_FPS_PRESETS.len() =>
            {
                let hz = WIN_FPS_PRESETS[(id - MENU_CMD_FPS_BASE) as usize];
                Some(Self::SetFps(hz))
            }
            id if (MENU_CMD_COLOR_BASE..=MENU_CMD_COLOR_BASE + 2).contains(&id) => {
                Some(Self::SetColorMode(ColorMode::from_u32(
                    id - MENU_CMD_COLOR_BASE,
                )))
            }
            id if (MENU_CMD_CODEC_BASE..=MENU_CMD_CODEC_BASE + 3).contains(&id) => Some(
                Self::SetCodecPreference(CodecPreference::from_u32(id - MENU_CMD_CODEC_BASE)),
            ),
            id if (MENU_CMD_PRIVACY_BASE..=MENU_CMD_PRIVACY_BASE + 2).contains(&id) => Some(
                Self::SetPrivacyMode(PrivacyScreenMode::from_u32(id - MENU_CMD_PRIVACY_BASE)),
            ),
            _ => None,
        }
    }
}

/// Snapshot captured before dropping `RefMut<WindowRuntime>` to render the native Win32 popup menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlCenterMenuSnapshot {
    pub anchor_screen_x: i32,
    pub anchor_screen_y: i32,
    pub align_left: bool,
    pub video_width: u32,
    pub video_height: u32,
    pub target_fps: u32,
    pub bitrate_kbps: u32,
    pub controller_width: u32,
    pub controller_height: u32,
    pub host_native_width: u32,
    pub host_native_height: u32,
    pub resolution_mode: ResolutionMode,
    pub quality_mode: StreamQualityMode,
    pub custom_bitrate_enabled: bool,
    pub custom_bitrate_kbps: u32,
    pub color_mode: ColorMode,
    pub codec_preference: CodecPreference,
    pub privacy_mode: PrivacyScreenMode,
    pub host_muted: bool,
    pub auto_lock_on_disconnect: bool,
    pub audio_enabled: bool,
    pub view_only: bool,
    pub virtual_display: bool,
    pub fullscreen: bool,
    pub hide_floating_ball_in_fullscreen: bool,
    pub mouse_locked: bool,
    pub show_stats: bool,
}

/// Declarative menu item tree used to build the native Win32 cascading `控制中心` popup menu
/// (also directly unit-tested to enforce 1:1 UU/macOS hierarchy and zero VIP/限免 clutter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCenterMenuItem {
    Command {
        id: u32,
        label: String,
        checked: bool,
    },
    Submenu {
        label: String,
        children: Vec<ControlCenterMenuItem>,
    },
    Separator,
}

/// Builds the exact 1:1 UU/macOS cascading `控制中心` menu hierarchy with zero VIP/限免 items.
pub fn build_control_center_menu_items(snap: ControlCenterMenuSnapshot) -> Vec<ControlCenterMenuItem> {
    let resolution_label = if snap.video_width > 0 && snap.video_height > 0 {
        format!("{}×{}", snap.video_width, snap.video_height)
    } else {
        "自动分辨率".to_string()
    };
    let display_root_label = if snap.virtual_display {
        format!("虚拟屏 ({resolution_label})")
    } else {
        format!("显示屏 1 ({resolution_label})")
    };
    let fullscreen_root_label = if snap.fullscreen {
        "退出全屏\tCtrl+Alt+F"
    } else {
        "进入全屏\tCtrl+Alt+F"
    };

    let other_res_children: Vec<ControlCenterMenuItem> = WIN_RES_PRESETS
        .iter()
        .enumerate()
        .map(|(i, &(w, h, lbl))| ControlCenterMenuItem::Command {
            id: MENU_CMD_RES_CUSTOM_BASE + i as u32,
            label: lbl.to_string(),
            checked: snap.resolution_mode == ResolutionMode::Custom
                && snap.video_width == w
                && snap.video_height == h,
        })
        .collect();

    let qual_presets: &[(StreamQualityMode, &str)] = &[
        (StreamQualityMode::Auto, "自动"),
        (StreamQualityMode::Smooth, "省流 (8 Mbps)"),
        (StreamQualityMode::Hd, "高清 (15 Mbps)"),
        (StreamQualityMode::UltraHd, "超清 (35 Mbps)"),
        (StreamQualityMode::Bluray, "蓝光 (60 Mbps)"),
        (StreamQualityMode::Original, "原画 (90 Mbps)"),
    ];
    let mut qual_children: Vec<ControlCenterMenuItem> = qual_presets
        .iter()
        .map(|&(mode, lbl)| ControlCenterMenuItem::Command {
            id: MENU_CMD_QUALITY_BASE + mode as u32,
            label: lbl.to_string(),
            checked: !snap.custom_bitrate_enabled && snap.quality_mode == mode,
        })
        .collect();

    let cur_custom_mbps = (snap.custom_bitrate_kbps + 500) / 1000;
    let mut bitrate_children: Vec<ControlCenterMenuItem> = WIN_BITRATE_PRESETS_MBPS
        .iter()
        .enumerate()
        .map(|(i, &mbps)| ControlCenterMenuItem::Command {
            id: MENU_CMD_BITRATE_MBPS_BASE + i as u32,
            label: format!("{mbps} Mbps"),
            checked: snap.custom_bitrate_enabled && cur_custom_mbps == mbps,
        })
        .collect();
    bitrate_children.push(ControlCenterMenuItem::Separator);
    bitrate_children.push(ControlCenterMenuItem::Command {
        id: MENU_CMD_BITRATE_DISABLE_CUSTOM,
        label: "关闭自定义码率（恢复画质预设）".to_string(),
        checked: !snap.custom_bitrate_enabled,
    });

    let fps_children: Vec<ControlCenterMenuItem> = WIN_FPS_PRESETS
        .iter()
        .enumerate()
        .map(|(i, &hz)| ControlCenterMenuItem::Command {
            id: MENU_CMD_FPS_BASE + i as u32,
            label: if hz == 60 {
                "60 帧 (推荐)".to_string()
            } else {
                format!("{hz} 帧")
            },
            checked: snap.target_fps == hz,
        })
        .collect();

    let color_children = vec![
        ControlCenterMenuItem::Command {
            id: MENU_CMD_COLOR_BASE,
            label: "常规色彩 (4:2:0)".to_string(),
            checked: snap.color_mode == ColorMode::Standard420,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_COLOR_BASE + 1,
            label: "真彩 (4:4:4)".to_string(),
            checked: snap.color_mode == ColorMode::TrueColor444,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_COLOR_BASE + 2,
            label: "HDR (10-bit)".to_string(),
            checked: snap.color_mode == ColorMode::Hdr10,
        },
    ];

    let codec_children = vec![
        ControlCenterMenuItem::Command {
            id: MENU_CMD_CODEC_BASE,
            label: "自动协商 (推荐)".to_string(),
            checked: snap.codec_preference == CodecPreference::Auto,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_CODEC_BASE + 1,
            label: "H.264".to_string(),
            checked: snap.codec_preference == CodecPreference::H264,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_CODEC_BASE + 2,
            label: "H.265 (HEVC)".to_string(),
            checked: snap.codec_preference == CodecPreference::Hevc,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_CODEC_BASE + 3,
            label: "AV1".to_string(),
            checked: snap.codec_preference == CodecPreference::Av1,
        },
    ];

    qual_children.push(ControlCenterMenuItem::Separator);
    qual_children.push(ControlCenterMenuItem::Submenu {
        label: if snap.custom_bitrate_enabled {
            format!("自定义码率 ({cur_custom_mbps} Mbps)")
        } else {
            "自定义码率".to_string()
        },
        children: bitrate_children,
    });
    qual_children.push(ControlCenterMenuItem::Submenu {
        label: format!("帧率上限 ({} 帧)", snap.target_fps),
        children: fps_children,
    });
    qual_children.push(ControlCenterMenuItem::Submenu {
        label: "色彩模式".to_string(),
        children: color_children,
    });
    qual_children.push(ControlCenterMenuItem::Submenu {
        label: "编码格式".to_string(),
        children: codec_children,
    });

    vec![
        ControlCenterMenuItem::Submenu {
            label: display_root_label,
            children: vec![
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_RES_FOLLOW_CONTROLLER,
                    label: format!(
                        "跟随当前显示屏 ({}×{})",
                        snap.controller_width, snap.controller_height
                    ),
                    checked: snap.resolution_mode == ResolutionMode::FollowController,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_RES_FOLLOW_HOST,
                    label: format!(
                        "跟随被控端 ({}×{})",
                        snap.host_native_width, snap.host_native_height
                    ),
                    checked: snap.resolution_mode == ResolutionMode::FollowHost,
                },
                ControlCenterMenuItem::Submenu {
                    label: "其他分辨率".to_string(),
                    children: other_res_children,
                },
                ControlCenterMenuItem::Separator,
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_VIRTUAL_DISPLAY,
                    label: if snap.virtual_display {
                        "关闭虚拟屏（切回物理屏）".to_string()
                    } else {
                        "切换至独立虚拟屏".to_string()
                    },
                    checked: snap.virtual_display,
                },
            ],
        },
        ControlCenterMenuItem::Submenu {
            label: "画质".to_string(),
            children: qual_children,
        },
        ControlCenterMenuItem::Submenu {
            label: "窗口".to_string(),
            children: vec![
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_FULLSCREEN,
                    label: "全屏 / 窗口化\tCtrl+Alt+F".to_string(),
                    checked: snap.fullscreen,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_HIDE_FLOATING_BALL,
                    label: "全屏状态隐藏悬浮球\tCtrl+Alt+G".to_string(),
                    checked: snap.hide_floating_ball_in_fullscreen,
                },
            ],
        },
        ControlCenterMenuItem::Submenu {
            label: "声音".to_string(),
            children: vec![
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_AUDIO,
                    label: "本机播放被控端声音".to_string(),
                    checked: snap.audio_enabled,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_HOST_MUTED,
                    label: "被控端静音（禁止被控端外放）".to_string(),
                    checked: snap.host_muted,
                },
            ],
        },
        ControlCenterMenuItem::Submenu {
            label: "安全".to_string(),
            children: vec![
                ControlCenterMenuItem::Submenu {
                    label: "防窥模式".to_string(),
                    children: vec![
                        ControlCenterMenuItem::Command {
                            id: MENU_CMD_PRIVACY_BASE,
                            label: "不启用".to_string(),
                            checked: snap.privacy_mode == PrivacyScreenMode::Off,
                        },
                        ControlCenterMenuItem::Command {
                            id: MENU_CMD_PRIVACY_BASE + 1,
                            label: "黑屏防护".to_string(),
                            checked: snap.privacy_mode == PrivacyScreenMode::BlankScreen,
                        },
                        ControlCenterMenuItem::Command {
                            id: MENU_CMD_PRIVACY_BASE + 2,
                            label: "关闭显示屏".to_string(),
                            checked: snap.privacy_mode == PrivacyScreenMode::CloseDisplay,
                        },
                    ],
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_AUTO_LOCK,
                    label: "结束远程自动锁屏".to_string(),
                    checked: snap.auto_lock_on_disconnect,
                },
                ControlCenterMenuItem::Separator,
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_TOGGLE_VIEW_ONLY,
                    label: "仅观看模式".to_string(),
                    checked: snap.view_only,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_SEND_CTRL_ALT_DEL,
                    label: "发送 Ctrl+Alt+Del".to_string(),
                    checked: false,
                },
            ],
        },
        ControlCenterMenuItem::Submenu {
            label: "外设".to_string(),
            children: vec![ControlCenterMenuItem::Command {
                id: MENU_CMD_TOGGLE_MOUSE_LOCK,
                label: "锁定 / 解锁鼠标\tCtrl+Alt+Shift+M".to_string(),
                checked: snap.mouse_locked,
            }],
        },
        ControlCenterMenuItem::Submenu {
            label: "工具".to_string(),
            children: vec![
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_OPEN_FILE_TRANSFER,
                    label: "文件传输".to_string(),
                    checked: false,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_OPEN_TERMINAL,
                    label: "远程终端".to_string(),
                    checked: false,
                },
                ControlCenterMenuItem::Command {
                    id: MENU_CMD_OPEN_PORT_FORWARDING,
                    label: "端口映射".to_string(),
                    checked: false,
                },
            ],
        },
        ControlCenterMenuItem::Submenu {
            label: "更多".to_string(),
            children: vec![ControlCenterMenuItem::Command {
                id: MENU_CMD_TOGGLE_SHOW_STATS,
                label: "常驻显示网络状态".to_string(),
                checked: snap.show_stats,
            }],
        },
        ControlCenterMenuItem::Separator,
        ControlCenterMenuItem::Command {
            id: MENU_CMD_TOGGLE_FULLSCREEN,
            label: fullscreen_root_label.to_string(),
            checked: false,
        },
        ControlCenterMenuItem::Command {
            id: MENU_CMD_DISCONNECT,
            label: "退出远控".to_string(),
            checked: false,
        },
    ]
}

struct OwnedMenu(Option<HMENU>);

impl OwnedMenu {
    fn new() -> Option<Self> {
        unsafe { CreatePopupMenu().ok().map(|h| Self(Some(h))) }
    }

    fn handle(&self) -> HMENU {
        self.0.unwrap_or_default()
    }

    /// Transfers ownership to a parent menu (`AppendMenuW(MF_POPUP)`), which destroys the submenu
    /// automatically when the parent menu is destroyed.
    fn into_raw(mut self) -> HMENU {
        self.0.take().unwrap_or_default()
    }
}

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            unsafe {
                let _ = DestroyMenu(h);
            }
        }
    }
}

unsafe fn populate_win32_menu(hmenu: HMENU, items: &[ControlCenterMenuItem]) -> bool {
    for item in items {
        match item {
            ControlCenterMenuItem::Separator => {
                if AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null()).is_err() {
                    return false;
                }
            }
            ControlCenterMenuItem::Command { id, label, checked } => {
                let wide: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();
                let flags: MENU_ITEM_FLAGS = if *checked {
                    MF_STRING | MF_CHECKED
                } else {
                    MF_STRING | MF_UNCHECKED
                };
                if AppendMenuW(hmenu, flags, *id as usize, PCWSTR(wide.as_ptr())).is_err() {
                    return false;
                }
            }
            ControlCenterMenuItem::Submenu { label, children } => {
                let Some(sub) = OwnedMenu::new() else {
                    return false;
                };
                if !populate_win32_menu(sub.handle(), children) {
                    return false;
                }
                let wide: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();
                let sub_raw = sub.handle();
                if AppendMenuW(
                    hmenu,
                    MF_POPUP | MF_STRING,
                    sub_raw.0 as usize,
                    PCWSTR(wide.as_ptr()),
                )
                .is_err()
                {
                    return false;
                }
                // Ownership transferred to parent `hmenu`.
                let _ = sub.into_raw();
            }
        }
    }
    true
}

/// Opens the native Win32 cascading `控制中心` menu strictly outside any `RefCell<WindowRuntime>`
/// borrow and returns the selected command ID (`0` if cancelled).
unsafe fn open_native_control_center_menu(hwnd: HWND, snap: ControlCenterMenuSnapshot) -> u32 {
    let Some(root) = OwnedMenu::new() else {
        return 0;
    };
    let items = build_control_center_menu_items(snap);
    if !populate_win32_menu(root.handle(), &items) {
        return 0;
    }

    let _ = SetForegroundWindow(hwnd);
    let align_flag = if snap.align_left {
        TPM_LEFTALIGN
    } else {
        TPM_RIGHTALIGN
    };
    let flags = (TPM_RETURNCMD | align_flag | TPM_TOPALIGN | TPM_LEFTBUTTON).0;
    let selected = TrackPopupMenuEx(
        root.handle(),
        flags,
        snap.anchor_screen_x,
        snap.anchor_screen_y,
        hwnd,
        None,
    );
    let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
    selected.0.max(0) as u32
}

/// Headless Win32 verification that the cascading `控制中心` `HMENU` builds via `CreatePopupMenu`
/// + `AppendMenuW`, reports the expected top-level item count, and destroys cleanly without leaks.
pub fn probe_control_center_popup_menu(
    snap: ControlCenterMenuSnapshot,
) -> Result<i32, NativePlayerError> {
    unsafe {
        let root = OwnedMenu::new().ok_or_else(|| {
            NativePlayerError::InitFailed("CreatePopupMenu failed for Control Center".to_string())
        })?;
        let items = build_control_center_menu_items(snap);
        if !populate_win32_menu(root.handle(), &items) {
            return Err(NativePlayerError::InitFailed(
                "AppendMenuW failed while building Control Center cascading menu".to_string(),
            ));
        }
        let count = GetMenuItemCount(Some(root.handle()));
        if count <= 0 {
            return Err(NativePlayerError::InitFailed(format!(
                "GetMenuItemCount returned unexpected count {count}"
            )));
        }
        Ok(count)
    }
}

/// RAII guard raising Windows multimedia timer resolution to 1ms during streaming
/// (matching upstream `moonlight-qt` `session.cpp:2081`). Without `timeBeginPeriod(1)`,
/// `moonlight-common-c`'s `PltSleepMs(1)` in `InputStream.c` sleeps up to 15.6ms!
struct WinTimerResolutionGuard(bool);

impl WinTimerResolutionGuard {
    fn acquire_1ms() -> Self {
        let ok = unsafe { timeBeginPeriod(1) } == TIMERR_NOERROR;
        Self(ok)
    }
}

impl Drop for WinTimerResolutionGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

/// Returns the primary Windows display's current refresh rate in Hz (e.g. 60, 120, 144, 240).
pub fn primary_display_refresh_hz() -> Option<u32> {
    let mut dm = DEVMODEW {
        dmSize: size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
    if ok.as_bool() && (15..=480).contains(&dm.dmDisplayFrequency) {
        Some(dm.dmDisplayFrequency)
    } else {
        None
    }
}

/// Returns the primary Windows display's physical pixel resolution `(width, height)`.
pub fn primary_display_resolution() -> Option<(u32, u32)> {
    let mut dm = DEVMODEW {
        dmSize: size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
    if ok.as_bool() && dm.dmPelsWidth >= 320 && dm.dmPelsHeight >= 240 {
        Some((dm.dmPelsWidth, dm.dmPelsHeight))
    } else {
        None
    }
}

// Windows 11 DWM refined window chrome attributes (no-op gracefully on Windows 10).
const DWMWA_WINDOW_CORNER_PREFERENCE_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(33);
const DWMWA_BORDER_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(34);
const DWMWA_CAPTION_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(35);
const DWMWA_TEXT_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(36);
const DWMWCP_DONOTROUND_VAL: u32 = 1;
const DWMWCP_ROUND_VAL: u32 = 2;

/// Frameless top resize hit-test height in DIPs when in restored windowed mode.
/// Disabled (`0`) when maximized so Fitts's Law top-edge hits reach `✕` / `HTCAPTION` at `y = 0`.
pub(crate) const TOP_RESIZE_BORDER_DIP: f32 = 4.0;

/// Diagonal corner resize zone width/height in DIPs along the top-left and top-right edges.
pub(crate) const CORNER_RESIZE_DIP: f32 = 10.0;

/// Minimum outer window dimensions in DIPs enforced via `WM_GETMINMAXINFO`.
pub(crate) const MIN_WINDOW_WIDTH_DIP: f32 = 540.0;
pub(crate) const MIN_WINDOW_HEIGHT_DIP: f32 = 360.0;

/// Computes the client top coordinate for `WM_NCCALCSIZE` (`wParam == TRUE`) on a framed
/// (`WS_CAPTION`) frameless-top-bar window after `DefWindowProcW` has already calculated the
/// exact DPI-aware invisible left/right/bottom resize borders (and maximized work-area insets).
///
/// - Restored mode: restores `orig.top`, eliminating the Win32 OS caption bar completely (`0px`)
///   while preserving native DWM shadow, rounded corners, and Aero Snap alignment.
/// - Maximized mode: insets `orig.top` by the off-screen window frame thickness so our 34px UU
///   top bar starts flush at `rcWork.top` with zero clipped pixels.
#[inline]
pub(crate) fn compute_frameless_nccalcsize_top(
    orig: RECT,
    def_rect: RECT,
    is_maximized: bool,
    frame_y: i32,
) -> i32 {
    if !is_maximized {
        orig.top
    } else {
        let bottom_inset = (orig.bottom - def_rect.bottom).max(0);
        let top_inset = if bottom_inset > 0 {
            bottom_inset
        } else {
            frame_y.max(0)
        };
        orig.top + top_inset
    }
}

/// Pure `WM_NCHITTEST` classifier for the unified frameless 34px UU top bar.
///
/// - Fullscreen or mouse-locked: always `HTCLIENT` (never hijacks remote pointer / resize).
/// - Outer invisible left/right/bottom resize borders from `DefWindowProcW`: preserved as-is,
///   upgrading top-corner `HTLEFT`/`HTRIGHT` to `HTTOPLEFT`/`HTTOPRIGHT` when restored.
/// - Restored top edge (`0 <= client_y < top_resize_px`): `HTTOPLEFT` / `HTTOP` / `HTTOPRIGHT`.
/// - Docked 34px bar (`0 <= client_y < bar_px`): interactive buttons return `HTCLIENT` (so D2D
///   renders crisp hover/click with zero legacy OS caption button bleed); all remaining bar area
///   returns `HTCAPTION` (native drag, Aero Snap, double-click maximize/restore, system menu).
/// - Video canvas (`client_y >= bar_px`): `HTCLIENT`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_frameless_nchittest(
    def_ht: isize,
    client_x: i32,
    client_y: i32,
    client_w: u32,
    client_h: u32,
    dpi: u32,
    fullscreen: bool,
    maximized: bool,
    mouse_locked: bool,
) -> isize {
    if fullscreen || mouse_locked {
        return HTCLIENT as isize;
    }

    let safe_dpi = dpi.max(96) as f32;
    let scale = safe_dpi / 96.0;
    let top_resize_px = if maximized {
        0
    } else {
        (TOP_RESIZE_BORDER_DIP * scale).round() as i32
    };
    let corner_px = if maximized {
        0
    } else {
        (CORNER_RESIZE_DIP * scale).round() as i32
    };

    if def_ht == HTLEFT as isize {
        return if !maximized && client_y < corner_px {
            HTTOPLEFT as isize
        } else {
            def_ht
        };
    }
    if def_ht == HTRIGHT as isize {
        return if !maximized && client_y < corner_px {
            HTTOPRIGHT as isize
        } else {
            def_ht
        };
    }
    if def_ht != HTCLIENT as isize {
        return def_ht;
    }

    if client_w == 0 || client_h == 0 {
        return HTCLIENT as isize;
    }

    let w_i32 = client_w as i32;
    if !maximized && client_y >= 0 && client_y < top_resize_px {
        if client_x < corner_px {
            return HTTOPLEFT as isize;
        }
        if client_x >= w_i32 - corner_px {
            return HTTOPRIGHT as isize;
        }
        return HTTOP as isize;
    }

    let bar_px = compute_top_bar_offset_px(client_h, safe_dpi) as i32;
    if client_y >= 0 && client_y < bar_px && client_x >= 0 && client_x < w_i32 {
        let inv_scale = 96.0 / safe_dpi;
        let dip_x = client_x as f32 * inv_scale;
        let dip_y = client_y as f32 * inv_scale;
        let dip_w = client_w as f32 * inv_scale;
        let layout = HudLayout::compute_for_mode(dip_w, mouse_locked, fullscreen);
        if layout.hit_test_button(dip_x, dip_y).is_some() {
            return HTCLIENT as isize;
        }
        return HTCAPTION as isize;
    }

    HTCLIENT as isize
}

/// Applies Windows 11 DWM frameless light chrome (rounded corners, subtle border, drop shadow
/// via 1px top DWM frame extension) for windowed mode.
unsafe fn apply_windowed_dwm_chrome(hwnd: HWND) {
    let dark = BOOL(0);
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        &dark as *const BOOL as *const c_void,
        size_of::<BOOL>() as u32,
    );
    let corner = DWMWCP_ROUND_VAL;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE_ID,
        &corner as *const u32 as *const c_void,
        size_of::<u32>() as u32,
    );
    // COLORREF is 0x00BBGGRR: caption #ECEEF2, border #DCDFE6, text #1D1D1F.
    let caption_color: u32 = 0x00F2_EEEC;
    let border_color: u32 = 0x00E6_DFDC;
    let text_color: u32 = 0x001F_1D1D;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_CAPTION_COLOR_ID,
        &caption_color as *const u32 as *const c_void,
        size_of::<u32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_BORDER_COLOR_ID,
        &border_color as *const u32 as *const c_void,
        size_of::<u32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_TEXT_COLOR_ID,
        &text_color as *const u32 as *const c_void,
        size_of::<u32>() as u32,
    );
    // Extending DWM frame by 1px on top preserves native Windows 10/11 drop shadow and rounded
    // frame composition after `WM_NCCALCSIZE` eliminates the OS caption bar; the opaque
    // `DXGI_ALPHA_MODE_IGNORE` D3D11 SwapChain paints cleanly over the entire client area.
    let margins = MARGINS {
        cxLeftWidth: 0,
        cxRightWidth: 0,
        cyTopHeight: 1,
        cyBottomHeight: 0,
    };
    let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
}

/// Disables rounded corners and DWM frame margins during borderless fullscreen so DWM DirectFlip
/// / Independent Flip stays uninhibited with crisp square corners.
unsafe fn apply_fullscreen_dwm_chrome(hwnd: HWND) {
    let corner = DWMWCP_DONOTROUND_VAL;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE_ID,
        &corner as *const u32 as *const c_void,
        size_of::<u32>() as u32,
    );
    let zero_margins = MARGINS {
        cxLeftWidth: 0,
        cxRightWidth: 0,
        cyTopHeight: 0,
        cyBottomHeight: 0,
    };
    let _ = DwmExtendFrameIntoClientArea(hwnd, &zero_margins);
}

static REGISTER_CLASS_ONCE: Once = Once::new();

/// Desired local OS cursor inside the client area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DesiredCursor {
    Hidden,
    Hand,
    Arrow,
}

/// Computes the desired local OS cursor in client coordinates (matching upstream `moonlight-qt`:
/// auto-hide local cursor over the active remote video region in interactive absolute mode, and
/// restore `Arrow`/`Hand` over HUD, letterbox bars, view-only mode, unfocused window, or outside).
pub(crate) fn compute_desired_cursor(
    mouse_locked: bool,
    view_only: bool,
    focused: bool,
    pointer_in_client: bool,
    hovered_hud_button: bool,
    in_visible_hud: bool,
    inside_video: bool,
) -> DesiredCursor {
    if mouse_locked {
        return DesiredCursor::Hidden;
    }
    if hovered_hud_button {
        return DesiredCursor::Hand;
    }
    if !view_only && focused && pointer_in_client && !in_visible_hud && inside_video {
        return DesiredCursor::Hidden;
    }
    DesiredCursor::Arrow
}

/// Returns whether `WH_KEYBOARD_LL` should be active.
/// Matches upstream `CSK_FULLSCREEN`: only hook system keys in fullscreen or mouse-locked mode
/// so windowed office use never blocks `Alt+Tab`, `Win`, or local Chinese IME.
#[inline]
pub(crate) const fn should_install_keyboard_hook(
    focused: bool,
    closed: bool,
    view_only: bool,
    fullscreen: bool,
    mouse_locked: bool,
) -> bool {
    focused && !closed && !view_only && (fullscreen || mouse_locked)
}

/// Pure-Rust tracker for absolute-mode mouse button presses, Win32 `SetCapture`/`ReleaseCapture`
/// lifecycle, black-bar click filtering, and HUD `WM_LBUTTONUP` suppression.
#[derive(Debug, Default, Clone)]
pub(crate) struct AbsoluteMouseState {
    pressed_mask: u8,
    captured: bool,
    hud_captured_buttons: u8,
    pressed_hud_button: Option<HudButton>,
    swallow_next_lbutton_up: bool,
}

impl AbsoluteMouseState {
    const fn button_bit(button: u8) -> u8 {
        match button {
            MOUSE_BUTTON_LEFT => 1 << 0,
            MOUSE_BUTTON_MIDDLE => 1 << 1,
            MOUSE_BUTTON_RIGHT => 1 << 2,
            MOUSE_BUTTON_X1 => 1 << 3,
            MOUSE_BUTTON_X2 => 1 << 4,
            _ => 0,
        }
    }

    pub(crate) const fn new() -> Self {
        Self {
            pressed_mask: 0,
            captured: false,
            hud_captured_buttons: 0,
            pressed_hud_button: None,
            swallow_next_lbutton_up: false,
        }
    }

    /// Marks that `WM_LBUTTONDOWN` hit the visible HUD so its matching `WM_LBUTTONUP` is consumed
    /// locally rather than leaking an orphan mouse-up event to the remote host.
    pub(crate) fn mark_hud_lbutton_down(&mut self) {
        self.hud_captured_buttons |= 1 << MOUSE_BUTTON_LEFT;
        self.swallow_next_lbutton_up = true;
    }

    fn clear_hud_press(&mut self) {
        self.pressed_hud_button = None;
        self.hud_captured_buttons = 0;
        self.swallow_next_lbutton_up = false;
    }

    fn on_pointer_leave(&mut self) {
        if !self.captured {
            self.clear_hud_press();
        }
    }

    fn acquire_capture(&mut self) -> bool {
        !std::mem::replace(&mut self.captured, true)
    }

    fn release_capture_if_idle(&mut self) -> bool {
        if self.pressed_mask != 0 || self.hud_captured_buttons != 0 || self.swallow_next_lbutton_up {
            return false;
        }
        std::mem::take(&mut self.captured)
    }

    fn on_hud_non_left_button_down(&mut self, button: u8) -> CaptureAction {
        self.hud_captured_buttons |= 1u8 << button;
        if self.acquire_capture() {
            CaptureAction::SetCapture
        } else {
            CaptureAction::None
        }
    }

    fn on_hud_lbutton_down(&mut self, hit: Option<HudButton>) -> CaptureAction {
        if matches!(
            hit,
            Some(HudButton::ControlCenter | HudButton::DisplayTab)
        ) {
            // TrackPopupMenuEx takes capture and consumes the matching button-up.
            self.clear_hud_press();
            return if self.release_capture_if_idle() {
                CaptureAction::ReleaseCapture
            } else {
                CaptureAction::None
            };
        }

        self.pressed_hud_button = hit;
        self.mark_hud_lbutton_down();
        if self.acquire_capture() {
            CaptureAction::SetCapture
        } else {
            CaptureAction::None
        }
    }

    /// Handles a button press in absolute mode.
    /// Returns `(forward_to_remote, should_call_set_capture)`:
    /// - Presses outside the effective video region (`!inside_video`) or in `view_only` are blocked.
    /// - Valid presses inside the video region arm `SetCapture` if not yet captured.
    pub(crate) fn on_button_down(
        &mut self,
        button: u8,
        inside_video: bool,
        view_only: bool,
    ) -> (bool, bool) {
        if view_only || !inside_video {
            return (false, false);
        }
        let bit = Self::button_bit(button);
        self.pressed_mask |= bit;
        (true, self.acquire_capture())
    }

    /// Handles a button release in absolute mode.
    /// Returns `(forward_to_remote, should_call_release_capture)`:
    /// - Releases matching a HUD click are consumed locally (`forward = false`).
    /// - All other releases pass through (including over black bars) so remote buttons never stick.
    /// - Releases Win32 capture once all tracked buttons are up.
    pub(crate) fn on_button_up(&mut self, button: u8) -> (bool, bool) {
        let mask = 1u8 << button;
        let mut local = self.hud_captured_buttons & mask != 0;
        self.hud_captured_buttons &= !mask;
        if button == MOUSE_BUTTON_LEFT {
            self.pressed_hud_button = None;
            local |= std::mem::take(&mut self.swallow_next_lbutton_up);
        }
        if !local {
            self.pressed_mask &= !Self::button_bit(button);
        }
        (!local, self.release_capture_if_idle())
    }

    fn video_button_down(
        &mut self,
        button: u8,
        inside_video: bool,
        view_only: bool,
    ) -> (Option<PlayerInputEvent>, CaptureAction) {
        let (forward, capture) = self.on_button_down(button, inside_video, view_only);
        let event = forward.then_some(PlayerInputEvent::MouseButton {
            button,
            pressed: true,
        });
        let action = if capture {
            CaptureAction::SetCapture
        } else {
            CaptureAction::None
        };
        (event, action)
    }

    fn button_up(&mut self, button: u8) -> (Option<PlayerInputEvent>, CaptureAction) {
        let (forward, release) = self.on_button_up(button);
        let event = forward.then_some(PlayerInputEvent::MouseButton {
            button,
            pressed: false,
        });
        let action = if release {
            CaptureAction::ReleaseCapture
        } else {
            CaptureAction::None
        };
        (event, action)
    }

    /// Clears capture state and returns `MouseButton { pressed: false }` events for every button
    /// still held (used on `WM_KILLFOCUS`, `WM_CAPTURECHANGED`, view-only switch, mouse lock, close).
    /// Also returns whether the caller should invoke Win32 `ReleaseCapture()`.
    pub(crate) fn release_all(&mut self) -> (Vec<PlayerInputEvent>, bool) {
        let was_captured = self.captured;
        self.captured = false;
        self.clear_hud_press();

        let mut events = Vec::new();
        let all_buttons = [
            MOUSE_BUTTON_LEFT,
            MOUSE_BUTTON_MIDDLE,
            MOUSE_BUTTON_RIGHT,
            MOUSE_BUTTON_X1,
            MOUSE_BUTTON_X2,
        ];
        for btn in all_buttons {
            let bit = Self::button_bit(btn);
            if (self.pressed_mask & bit) != 0 {
                events.push(PlayerInputEvent::MouseButton {
                    button: btn,
                    pressed: false,
                });
            }
        }
        self.pressed_mask = 0;
        (events, was_captured)
    }
}

/// Action chosen when the canonical escape chord (`Ctrl+Alt+Shift+Q`) fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EscapeChordOutcome {
    UnlockMouse,
    ExitFullscreen,
    Disconnect,
}

/// Progressive escape-chord decision:
/// 1. If relative mouse lock is active, release mouse lock first.
/// 2. Else if borderless fullscreen is active, exit fullscreen.
/// 3. Else (already unlocked and windowed), trigger session disconnect.
#[inline]
pub(crate) const fn decide_escape_chord_outcome(
    mouse_locked: bool,
    fullscreen: bool,
) -> EscapeChordOutcome {
    if mouse_locked {
        EscapeChordOutcome::UnlockMouse
    } else if fullscreen {
        EscapeChordOutcome::ExitFullscreen
    } else {
        EscapeChordOutcome::Disconnect
    }
}

/// Native file-drop integration backend bound to the Win32 GPU streaming window.
///
/// `WmDropFiles` uses `DragAcceptFiles` + `WM_DROPFILES` (`DragQueryFileW` / `DragFinish`) for
/// zero-COM-overhead Explorer local file drops. `OleDropTarget` is reserved so the player can be
/// smoothly upgraded to COM OLE `IDropTarget` (`RegisterDragDrop` / `CF_HDROP` / drag-over hover
/// feedback) without changing `NativePlayerConfig.on_file_drop` or introducing any networking into
/// the player crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDropBackend {
    WmDropFiles,
    #[allow(dead_code)]
    OleDropTarget,
}

/// Normalized local file-drop event emitted by any `NativeFileDropTarget` backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeFileDropPayload {
    pub paths: Vec<PathBuf>,
    pub backend: FileDropBackend,
}

/// Window-bound native file-drop target contract designed for smooth `WM_DROPFILES` ->
/// OLE `IDropTarget` upgrade.
pub(crate) trait NativeFileDropTarget {
    #[allow(dead_code)]
    fn backend(&self) -> FileDropBackend;
    fn on_wm_dropfiles(&self, wparam: WPARAM) -> Option<NativeFileDropPayload>;
    fn detach(&mut self);
}

/// Parses a single UTF-16 path buffer (stopping at the first NUL terminator) into a lossless
/// Windows `PathBuf`, returning `None` if empty.
pub fn parse_utf16_drop_path(wide: &[u16]) -> Option<PathBuf> {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    if len == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&wide[..len])))
}

/// Parses a Win32 `DROPFILES` double-NUL-terminated UTF-16 path list (shared format for both
/// `HDROP` and future OLE `IDropTarget` `CF_HDROP` `STGMEDIUM` payloads).
pub fn parse_hdrop_double_nul_utf16_list(wide: &[u16]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut start = 0usize;
    while start < wide.len() {
        let end = wide[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|rel| start + rel)
            .unwrap_or(wide.len());
        if end == start {
            // Double-NUL sentinel reached.
            break;
        }
        if let Some(path) = parse_utf16_drop_path(&wide[start..end]) {
            paths.push(path);
        }
        start = end + 1;
    }
    paths
}

struct ScopeFinish<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for ScopeFinish<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Executes the two-phase Win32 `DragQueryFileW` protocol (`index = 0xFFFF_FFFF` for count,
/// `buf = None` for UTF-16 code-unit count, `buf = Some(slice)` to copy characters) and guarantees
/// `finish` (`DragFinish`) runs exactly once on every exit path.
pub(crate) fn extract_paths_with_query<Q, F>(mut query: Q, finish: F) -> Vec<PathBuf>
where
    Q: FnMut(u32, Option<&mut [u16]>) -> u32,
    F: FnOnce(),
{
    let _finish_guard = ScopeFinish(Some(finish));
    let count = query(u32::MAX, None);
    if count == 0 {
        return Vec::new();
    }

    let mut paths = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let char_len = query(idx, None) as usize;
        if char_len == 0 {
            continue;
        }
        let mut buf = vec![0u16; char_len + 1];
        let copied = query(idx, Some(&mut buf)) as usize;
        if copied == 0 {
            continue;
        }
        let usable = copied.min(buf.len());
        if let Some(path) = parse_utf16_drop_path(&buf[..usable]) {
            paths.push(path);
        }
    }
    paths
}

/// Reads all UTF-16 local file paths from a Win32 `HDROP` handle via `DragQueryFileW` and always
/// releases the handle via `DragFinish`.
pub(crate) unsafe fn query_hdrop_paths(hdrop: HDROP) -> Vec<PathBuf> {
    if hdrop.0.is_null() {
        return Vec::new();
    }
    extract_paths_with_query(
        |idx, buf| DragQueryFileW(hdrop, idx, buf),
        || DragFinish(hdrop),
    )
}

/// `WM_DROPFILES` implementation of `NativeFileDropTarget` backed by `DragAcceptFiles`.
struct WmDropFilesTarget {
    hwnd: HWND,
    attached: bool,
}

impl WmDropFilesTarget {
    fn attach(hwnd: HWND) -> Self {
        unsafe {
            DragAcceptFiles(hwnd, true);
        }
        Self {
            hwnd,
            attached: true,
        }
    }
}

impl NativeFileDropTarget for WmDropFilesTarget {
    fn backend(&self) -> FileDropBackend {
        FileDropBackend::WmDropFiles
    }

    fn on_wm_dropfiles(&self, wparam: WPARAM) -> Option<NativeFileDropPayload> {
        let hdrop = HDROP(wparam.0 as *mut c_void);
        let paths = unsafe { query_hdrop_paths(hdrop) };
        if paths.is_empty() {
            None
        } else {
            Some(NativeFileDropPayload {
                paths,
                backend: FileDropBackend::WmDropFiles,
            })
        }
    }

    fn detach(&mut self) {
        if self.attached {
            self.attached = false;
            unsafe {
                DragAcceptFiles(self.hwnd, false);
            }
        }
    }
}

impl Drop for WmDropFilesTarget {
    fn drop(&mut self) {
        self.detach();
    }
}

/// Shared cross-thread state synchronized between `WindowsPlayerInner` and the Win32 UI thread.
pub(crate) struct SharedWindowState {
    pub closed: AtomicBool,
    pub view_only: AtomicBool,
    pub virtual_display: AtomicBool,
    pub audio_enabled: AtomicBool,
    pub present_pending: AtomicBool,
    pub video_width: AtomicU32,
    pub video_height: AtomicU32,
    pub rtt_ms: AtomicU32,
    pub fps: AtomicU32,
    pub rendered_frames: Arc<AtomicU64>,
    pub first_frame_presented: Arc<AtomicBool>,
    pub device_generation: AtomicU64,
    pub active_device: Mutex<Option<SendD3d11Device>>,
    pub latest_frame: Mutex<Option<DecodedVideoFrame>>,
    pub stream_state: Mutex<Option<NativeStreamState>>,
    pub on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>,
    pub on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync>,
    pub on_file_drop: Option<Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>>,
    pub device_name: String,
    window_closed_emitted: AtomicBool,
}

impl SharedWindowState {
    pub(crate) fn new(config: NativePlayerConfig) -> Self {
        Self {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(config.view_only),
            virtual_display: AtomicBool::new(config.virtual_display),
            audio_enabled: AtomicBool::new(true),
            present_pending: AtomicBool::new(false),
            video_width: AtomicU32::new(config.width),
            video_height: AtomicU32::new(config.height),
            rtt_ms: AtomicU32::new(0),
            fps: AtomicU32::new(config.fps),
            rendered_frames: Arc::new(AtomicU64::new(0)),
            first_frame_presented: Arc::new(AtomicBool::new(false)),
            device_generation: AtomicU64::new(0),
            active_device: Mutex::new(None),
            latest_frame: Mutex::new(None),
            stream_state: Mutex::new(None),
            on_input: config.on_input,
            on_control: config.on_control,
            on_file_drop: config.on_file_drop,
            device_name: config.device_name,
            window_closed_emitted: AtomicBool::new(false),
        }
    }

    pub(crate) fn emit_input(&self, ev: PlayerInputEvent) {
        if !self.closed.load(Ordering::Acquire) && !self.view_only.load(Ordering::Acquire) {
            (self.on_input)(ev);
        }
    }

    pub(crate) fn emit_control(&self, ev: PlayerControlEvent) {
        if ev == PlayerControlEvent::WindowClosed {
            if self.window_closed_emitted.swap(true, Ordering::AcqRel) {
                return;
            }
            (self.on_control)(ev);
        } else if !self.closed.load(Ordering::Acquire) {
            (self.on_control)(ev);
        }
    }

    pub(crate) fn emit_file_drop(&self, paths: Vec<PathBuf>) {
        if paths.is_empty() || self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(ref on_file_drop) = self.on_file_drop {
            on_file_drop(paths);
        }
    }
}

/// Deferred Win32 mouse capture action executed strictly after dropping `&mut WindowRuntime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureAction {
    None,
    SetCapture,
    ReleaseCapture,
}

/// Deferred Win32 window-lifecycle / geometry actions returned from `WindowRuntime::handle_message`
/// and executed strictly AFTER dropping the `&mut WindowRuntime` borrow in `player_wnd_proc`.
///
/// Prevents re-entrant `&mut WindowRuntime` aliasing UB and Use-After-Free when synchronous Win32
/// APIs (`DestroyWindow`, `SetWindowPos`, `SetWindowLongW`, `SetWindowPlacement`, `ReleaseCapture`)
/// immediately dispatch nested messages (`WM_SIZE`, `WM_CAPTURECHANGED`, `WM_DESTROY`,
/// `WM_NCDESTROY`) back into `player_wnd_proc`.
enum WindowAction {
    None,
    DestroyWindow,
    MinimizeWindow,
    ToggleMaximizeWindow,
    SetWindowPos {
        rect: RECT,
        flags: SET_WINDOW_POS_FLAGS,
        render_after: bool,
    },
    EnterFullscreen {
        new_style: i32,
        monitor_rect: RECT,
    },
    ExitFullscreen {
        saved_style: i32,
        saved_ex_style: i32,
        saved_placement: WINDOWPLACEMENT,
    },
    OpenControlCenterMenu(ControlCenterMenuSnapshot),
}

struct PostActions {
    capture: CaptureAction,
    window: WindowAction,
    dropped_files: Option<Vec<PathBuf>>,
}

impl PostActions {
    const fn none() -> Self {
        Self {
            capture: CaptureAction::None,
            window: WindowAction::None,
            dropped_files: None,
        }
    }

    const fn window(window: WindowAction) -> Self {
        Self {
            capture: CaptureAction::None,
            window,
            dropped_files: None,
        }
    }

    const fn capture(capture: CaptureAction) -> Self {
        Self {
            capture,
            window: WindowAction::None,
            dropped_files: None,
        }
    }

    fn with_fallback_capture(mut self, capture: CaptureAction) -> Self {
        if self.capture == CaptureAction::None {
            self.capture = capture;
        }
        self
    }

    const fn file_drop(paths: Vec<PathBuf>) -> Self {
        Self {
            capture: CaptureAction::None,
            window: WindowAction::None,
            dropped_files: Some(paths),
        }
    }

    fn is_empty(&self) -> bool {
        self.capture == CaptureAction::None
            && matches!(self.window, WindowAction::None)
            && self.dropped_files.is_none()
    }
}

/// UI-thread-only runtime state attached to `HWND` via `GWLP_USERDATA` inside a `RefCell`.
struct WindowRuntime {
    hwnd: HWND,
    shared: Arc<SharedWindowState>,
    renderer: D3d11Renderer,
    input: Win32InputManager,
    file_drop: Box<dyn NativeFileDropTarget>,
    mouse_state: AbsoluteMouseState,
    hud_hover: HudHoverController,
    hud_state: HudRenderState,
    hud_dirty: bool,
    current_frame: Option<DecodedVideoFrame>,
    client_width: u32,
    client_height: u32,
    dpi: u32,
    fullscreen: bool,
    maximized: bool,
    saved_placement: WINDOWPLACEMENT,
    saved_style: i32,
    saved_ex_style: i32,
    hud_timer_active: bool,
    clock_timer_active: bool,
    session_started_at: Instant,
    last_sent_mouse_xy: Option<(i16, i16)>,
    tracking_mouse_leave: bool,
    pointer_in_hud: bool,
    focused: bool,
    arrow_cursor: HCURSOR,
    hand_cursor: HCURSOR,
    ball_drag_start_dip: Option<(f32, f32)>,
    ball_origin_at_drag_start: Option<(f32, f32)>,
    ball_did_drag: bool,
}

impl WindowRuntime {
    #[inline]
    fn is_bar_docked(&self) -> bool {
        !self.fullscreen
    }

    #[inline]
    fn is_floating_ball_visible(&self) -> bool {
        if !self.fullscreen {
            return false;
        }
        if self.hud_state.menu_open || self.hud_state.floating_ball_dragging {
            return true;
        }
        !self.hud_state.hide_floating_ball_in_fullscreen && self.hud_hover.is_visible()
    }

    #[inline]
    fn is_bar_visible(&self) -> bool {
        self.is_bar_docked()
    }

    #[inline]
    fn video_top_offset_px(&self) -> u32 {
        if self.is_bar_docked() {
            compute_top_bar_offset_px(self.client_height, self.dpi as f32)
        } else {
            0
        }
    }

    fn sync_hud_state_from_shared(&mut self) {
        if let Ok(guard) = self.shared.stream_state.lock() {
            if let Some(s) = *guard {
                self.hud_state.apply_stream_state(s);
            }
        }
        self.hud_state.rtt_ms = self.shared.rtt_ms.load(Ordering::Acquire);
        self.hud_state.fps = self.shared.fps.load(Ordering::Acquire);
        let vw = self.shared.video_width.load(Ordering::Acquire);
        let vh = self.shared.video_height.load(Ordering::Acquire);
        if vw > 0 && vh > 0 {
            self.hud_state.video_width = vw;
            self.hud_state.video_height = vh;
        }
        self.hud_state.audio_enabled = self.shared.audio_enabled.load(Ordering::Acquire);
        self.hud_state.view_only = self.shared.view_only.load(Ordering::Acquire);
        self.hud_state.virtual_display = self.shared.virtual_display.load(Ordering::Acquire);
        self.hud_state.fullscreen = self.fullscreen;
        let zoomed = !self.fullscreen && unsafe { IsZoomed(self.hwnd).as_bool() };
        self.maximized = zoomed;
        self.hud_state.maximized = zoomed;
        self.hud_state.mouse_locked = self.input.is_mouse_locked();
        self.hud_state.opacity = self.hud_hover.opacity();
        self.hud_state.elapsed_secs = self.session_started_at.elapsed().as_secs();
    }

    fn schedule_present(&self) {
        if !self.shared.present_pending.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = PostMessageW(Some(self.hwnd), WM_APP_PRESENT, WPARAM(0), LPARAM(0));
            }
        }
    }

    fn mark_hud_dirty_and_schedule(&mut self) {
        self.hud_dirty = true;
        self.schedule_present();
    }

    fn ensure_hud_timer(&mut self) {
        let should_run_anim = self.fullscreen
            && !self.hud_state.menu_open
            && !self.hud_state.floating_ball_dragging
            && self.hud_hover.needs_timer();
        if should_run_anim && !self.hud_timer_active {
            unsafe {
                let _ = SetTimer(Some(self.hwnd), HUD_TIMER_ID, HUD_TIMER_INTERVAL_MS, None);
            }
            self.hud_timer_active = true;
        } else if !should_run_anim && self.hud_timer_active {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), HUD_TIMER_ID);
            }
            self.hud_timer_active = false;
        }

        let should_run_clock = self.is_bar_visible() || self.hud_state.show_stats;
        if should_run_clock && !self.clock_timer_active {
            unsafe {
                let _ = SetTimer(
                    Some(self.hwnd),
                    CLOCK_TIMER_ID,
                    CLOCK_TIMER_INTERVAL_MS,
                    None,
                );
            }
            self.clock_timer_active = true;
        } else if !should_run_clock && self.clock_timer_active {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), CLOCK_TIMER_ID);
            }
            self.clock_timer_active = false;
        }
    }

    fn send_mouse_pos_immediate(&mut self, ev: PlayerInputEvent) {
        let xy = match ev {
            PlayerInputEvent::MousePosition { x, y, .. } => Some((x, y)),
            _ => None,
        };
        if xy.is_some() && self.last_sent_mouse_xy == xy {
            return;
        }
        self.last_sent_mouse_xy = xy;
        self.shared.emit_input(ev);
    }

    fn render_now(&mut self, force_present: bool) {
        if self.client_width == 0 || self.client_height == 0 {
            return;
        }

        // Pull the latest decoded frame (if a newer one arrived) before presenting.
        let mut is_new_video_frame = false;
        if let Ok(mut guard) = self.shared.latest_frame.lock() {
            if let Some(new_frame) = guard.take() {
                self.current_frame = Some(new_frame);
                is_new_video_frame = true;
            }
        }

        if !is_new_video_frame && !self.hud_dirty && !force_present {
            return;
        }
        self.hud_dirty = false;

        self.sync_hud_state_from_shared();
        let outcome = self.renderer.render_and_present(
            self.current_frame.as_ref(),
            &self.hud_state,
            is_new_video_frame,
        );

        if outcome == PresentOutcome::DeviceResetNeedIdr {
            // Drop any frame and shared device ref tied to the lost D3D11 device before rebuilding.
            self.current_frame = None;
            if let Ok(mut guard) = self.shared.latest_frame.lock() {
                *guard = None;
            }
            if let Ok(mut dev_guard) = self.shared.active_device.lock() {
                *dev_guard = None;
            }
            match self.renderer.rebuild_after_device_lost() {
                Ok(new_dev) => {
                    if let Ok(mut dev_guard) = self.shared.active_device.lock() {
                        *dev_guard = Some(new_dev);
                    }
                    self.shared.device_generation.fetch_add(1, Ordering::AcqRel);
                }
                Err(err) => {
                    tracing::error!("Failed to rebuild D3D11 renderer after device loss: {err}");
                }
            }
        }
    }

    /// Prepares borderless fullscreen enter/exit without invoking re-entrant Win32 APIs while
    /// `&mut WindowRuntime` is borrowed; the returned `WindowAction` executes after the borrow ends.
    fn prepare_toggle_borderless_fullscreen(&mut self) -> WindowAction {
        unsafe {
            if !self.fullscreen {
                self.saved_placement.length = size_of::<WINDOWPLACEMENT>() as u32;
                let _ = GetWindowPlacement(self.hwnd, &mut self.saved_placement);
                self.saved_style = GetWindowLongW(self.hwnd, GWL_STYLE);
                self.saved_ex_style = GetWindowLongW(self.hwnd, GWL_EXSTYLE);

                let monitor = MonitorFromWindow(self.hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                if GetMonitorInfoW(monitor, &mut mi).as_bool() {
                    let new_style = ((self.saved_style as u32 & !WS_OVERLAPPEDWINDOW.0)
                        | WS_POPUP.0
                        | WS_VISIBLE.0) as i32;
                    self.fullscreen = true;
                    self.hud_state.active_popover = HudPopoverKind::None;
                    self.hud_state.floating_ball_dragging = false;
                    self.hud_state.floating_ball_drag_pos = None;
                    if !self.hud_state.hide_floating_ball_in_fullscreen {
                        self.hud_hover.nudge_reveal(2.4);
                    } else {
                        self.hud_hover.reset_collapsed();
                    }
                    self.ensure_hud_timer();
                    return WindowAction::EnterFullscreen {
                        new_style,
                        monitor_rect: mi.rcMonitor,
                    };
                }
                WindowAction::None
            } else {
                self.fullscreen = false;
                self.hud_state.active_popover = HudPopoverKind::None;
                self.hud_state.floating_ball_dragging = false;
                self.hud_state.floating_ball_drag_pos = None;
                self.hud_hover.reset_collapsed();
                self.ensure_hud_timer();
                WindowAction::ExitFullscreen {
                    saved_style: self.saved_style,
                    saved_ex_style: self.saved_ex_style,
                    saved_placement: self.saved_placement,
                }
            }
        }
    }

    fn release_mouse_capture_and_buttons(&mut self, request_win32_release: bool) -> CaptureAction {
        if self.hud_state.floating_ball_dragging {
            self.hud_state.floating_ball_dragging = false;
            self.ball_drag_start_dip = None;
            self.ball_origin_at_drag_start = None;
            self.ball_did_drag = false;
            self.hud_state.floating_ball_drag_pos = None;
            self.mark_hud_dirty_and_schedule();
        }
        let (released_events, was_captured) = self.mouse_state.release_all();
        for ev in released_events {
            (self.shared.on_input)(ev);
        }
        if request_win32_release && was_captured {
            CaptureAction::ReleaseCapture
        } else {
            CaptureAction::None
        }
    }

    fn handle_toggle_mouse_lock(&mut self) -> CaptureAction {
        let currently_locked = self.input.is_mouse_locked();
        if !currently_locked
            && (self.shared.view_only.load(Ordering::Acquire) || !self.focused)
        {
            return CaptureAction::None;
        }
        let capture = self.release_mouse_capture_and_buttons(true);
        let next = !currently_locked;
        self.input.set_mouse_lock(next);
        if next {
            self.last_sent_mouse_xy = None;
            self.hud_hover.on_pointer_leave();
            self.hud_state.hovered_button = None;
            self.pointer_in_hud = false;
            self.hud_hover.nudge_reveal(2.0);
        } else if self.fullscreen {
            self.hud_hover.nudge_reveal(2.0);
        } else {
            self.hud_hover.reset_collapsed();
        }
        self.sync_hook_state();
        self.ensure_hud_timer();
        self.apply_cursor_for_current_pos();
        self.mark_hud_dirty_and_schedule();
        capture
    }

    fn handle_escape_chord(&mut self) -> PostActions {
        // Ensure any remaining held keys are flushed to the remote host.
        let shared = Arc::clone(&self.shared);
        self.input.release_pressed_keys(|ev| shared.emit_input(ev));

        match decide_escape_chord_outcome(self.input.is_mouse_locked(), self.fullscreen) {
            EscapeChordOutcome::UnlockMouse => PostActions::capture(self.handle_toggle_mouse_lock()),
            EscapeChordOutcome::ExitFullscreen => {
                let window_action = self.prepare_toggle_borderless_fullscreen();
                self.ensure_hud_timer();
                self.apply_cursor_for_current_pos();
                if matches!(window_action, WindowAction::None) {
                    self.mark_hud_dirty_and_schedule();
                }
                PostActions::window(window_action)
            }
            EscapeChordOutcome::Disconnect => {
                self.shared.emit_control(PlayerControlEvent::Disconnect);
                PostActions::capture(self.release_mouse_capture_and_buttons(true))
            }
        }
    }

    fn dispatch_chord_action(&mut self, action: KeyChordAction) -> PostActions {
        match action {
            KeyChordAction::None => PostActions::none(),
            KeyChordAction::Escape => self.handle_escape_chord(),
            KeyChordAction::ToggleMouseLock => {
                PostActions::capture(self.handle_toggle_mouse_lock())
            }
        }
    }

    fn prepare_open_control_center_menu(&mut self, anchor_tab: bool) -> WindowAction {
        let safe_dpi = self.dpi.max(96) as f32;
        let dip_w = self.client_width as f32 * 96.0 / safe_dpi;
        let dip_h = self.client_height as f32 * 96.0 / safe_dpi;
        let px_per_dip = safe_dpi / 96.0;

        let (anchor_dip_x, anchor_dip_y, align_left) = if self.fullscreen {
            let fb = FloatingBallLayout::compute(
                dip_w,
                dip_h,
                self.hud_state.floating_ball_edge,
                self.hud_state.floating_ball_percent,
                self.hud_state.floating_ball_drag_pos,
            );
            match self.hud_state.floating_ball_edge {
                crate::sys_windows::hud_d2d::FloatingBallEdge::Left => {
                    (fb.ball.right + 4.0, fb.ball.top, true)
                }
                crate::sys_windows::hud_d2d::FloatingBallEdge::Right => {
                    (fb.ball.left - 4.0, fb.ball.top, false)
                }
                crate::sys_windows::hud_d2d::FloatingBallEdge::Top => {
                    let left_side = (fb.ball.left + fb.ball.right) * 0.5 < dip_w * 0.5;
                    if left_side {
                        (fb.ball.left, fb.ball.bottom + 6.0, true)
                    } else {
                        (fb.ball.right, fb.ball.bottom + 6.0, false)
                    }
                }
            }
        } else {
            let layout = HudLayout::compute(dip_w, self.input.is_mouse_locked());
            if anchor_tab && !layout.display_tab_rect.is_empty() {
                (layout.display_tab_rect.left, layout.display_tab_rect.bottom + 4.0, true)
            } else {
                (layout.control_center_btn.right, layout.control_center_btn.bottom + 4.0, false)
            }
        };

        let mut anchor = POINT {
            x: (anchor_dip_x * px_per_dip).round() as i32,
            y: (anchor_dip_y * px_per_dip).round() as i32,
        };
        unsafe {
            let _ = ClientToScreen(self.hwnd, &mut anchor);
        }

        self.hud_state.active_popover = HudPopoverKind::None;
        self.hud_state.menu_open = true;
        // Temporarily suspend WH_KEYBOARD_LL so Up/Down/Enter/Esc navigate the native Win32 menu.
        self.sync_hook_state();
        self.ensure_hud_timer();
        self.render_now(true);

        WindowAction::OpenControlCenterMenu(ControlCenterMenuSnapshot {
            anchor_screen_x: anchor.x,
            anchor_screen_y: anchor.y,
            align_left,
            video_width: self.shared.video_width.load(Ordering::Acquire),
            video_height: self.shared.video_height.load(Ordering::Acquire),
            target_fps: self.hud_state.target_fps,
            bitrate_kbps: self.hud_state.bitrate_kbps,
            controller_width: self.hud_state.controller_width,
            controller_height: self.hud_state.controller_height,
            host_native_width: self.hud_state.host_native_width,
            host_native_height: self.hud_state.host_native_height,
            resolution_mode: self.hud_state.resolution_mode,
            quality_mode: self.hud_state.quality_mode,
            custom_bitrate_enabled: self.hud_state.custom_bitrate_enabled,
            custom_bitrate_kbps: self.hud_state.custom_bitrate_kbps,
            color_mode: self.hud_state.color_mode,
            codec_preference: self.hud_state.codec_preference,
            privacy_mode: self.hud_state.privacy_mode,
            host_muted: self.hud_state.host_muted,
            auto_lock_on_disconnect: self.hud_state.auto_lock_on_disconnect,
            audio_enabled: self.shared.audio_enabled.load(Ordering::Acquire),
            view_only: self.shared.view_only.load(Ordering::Acquire),
            virtual_display: self.shared.virtual_display.load(Ordering::Acquire),
            fullscreen: self.fullscreen,
            hide_floating_ball_in_fullscreen: self.hud_state.hide_floating_ball_in_fullscreen,
            mouse_locked: self.input.is_mouse_locked(),
            show_stats: self.hud_state.show_stats,
        })
    }

    fn toggle_hide_floating_ball_in_fullscreen(&mut self) {
        self.hud_state.hide_floating_ball_in_fullscreen =
            !self.hud_state.hide_floating_ball_in_fullscreen;
        if self.fullscreen {
            if self.hud_state.hide_floating_ball_in_fullscreen {
                self.hud_hover.reset_collapsed();
            } else {
                self.hud_hover.nudge_reveal(2.4);
            }
            self.ensure_hud_timer();
            self.mark_hud_dirty_and_schedule();
        }
    }

    fn apply_control_center_command(&mut self, cmd: ControlCenterCommand) -> PostActions {
        match cmd {
            ControlCenterCommand::CycleQuality => {
                self.shared.emit_control(PlayerControlEvent::CycleQuality);
                PostActions::none()
            }
            ControlCenterCommand::ToggleFullscreen => {
                PostActions::window(self.prepare_toggle_borderless_fullscreen())
            }
            ControlCenterCommand::ToggleAudio => self.handle_hud_button(HudButton::AudioToggle),
            ControlCenterCommand::ToggleViewOnly => {
                self.handle_hud_button(HudButton::ViewOnlyToggle)
            }
            ControlCenterCommand::SendCtrlAltDel => {
                self.handle_hud_button(HudButton::SendCtrlAltDel)
            }
            ControlCenterCommand::ToggleMouseLock => {
                self.handle_hud_button(HudButton::MouseLockToggle)
            }
            ControlCenterCommand::ToggleShowStats => {
                self.hud_state.show_stats = !self.hud_state.show_stats;
                self.ensure_hud_timer();
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            ControlCenterCommand::ToggleVirtualDisplay => {
                let next = !self.shared.virtual_display.load(Ordering::Acquire);
                self.shared.virtual_display.store(next, Ordering::Release);
                self.hud_state.virtual_display = next;
                self.shared
                    .emit_control(PlayerControlEvent::ToggleVirtualDisplay(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            ControlCenterCommand::SetResolution {
                mode,
                width,
                height,
            } => {
                self.shared.emit_control(PlayerControlEvent::SetResolution {
                    mode,
                    width,
                    height,
                    virtual_display: None,
                    fps: None,
                });
                PostActions::none()
            }
            ControlCenterCommand::SetQualityMode(mode) => {
                self.shared
                    .emit_control(PlayerControlEvent::SetQualityMode(mode));
                PostActions::none()
            }
            ControlCenterCommand::SetBitrate {
                custom,
                bitrate_kbps,
            } => {
                self.shared.emit_control(PlayerControlEvent::SetBitrate {
                    custom,
                    bitrate_kbps,
                });
                PostActions::none()
            }
            ControlCenterCommand::SetFps(hz) => {
                self.shared.emit_control(PlayerControlEvent::SetFps(hz));
                PostActions::none()
            }
            ControlCenterCommand::SetColorMode(mode) => {
                self.shared
                    .emit_control(PlayerControlEvent::SetColorMode(mode));
                PostActions::none()
            }
            ControlCenterCommand::SetCodecPreference(pref) => {
                self.shared
                    .emit_control(PlayerControlEvent::SetCodecPreference(pref));
                PostActions::none()
            }
            ControlCenterCommand::SetPrivacyMode(mode) => {
                self.shared
                    .emit_control(PlayerControlEvent::SetPrivacyMode(mode));
                PostActions::none()
            }
            ControlCenterCommand::ToggleHostMuted => {
                let next = !self.hud_state.host_muted;
                self.hud_state.host_muted = next;
                self.shared
                    .emit_control(PlayerControlEvent::SetHostMuted(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            ControlCenterCommand::ToggleAutoLock => {
                let next = !self.hud_state.auto_lock_on_disconnect;
                self.hud_state.auto_lock_on_disconnect = next;
                self.shared
                    .emit_control(PlayerControlEvent::SetAutoLockOnDisconnect(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            ControlCenterCommand::ToggleHideFloatingBall => {
                self.toggle_hide_floating_ball_in_fullscreen();
                PostActions::none()
            }
            ControlCenterCommand::OpenFileTransfer => {
                self.shared
                    .emit_control(PlayerControlEvent::OpenFileTransfer);
                PostActions::none()
            }
            ControlCenterCommand::OpenTerminal => {
                self.shared.emit_control(PlayerControlEvent::OpenTerminal);
                PostActions::none()
            }
            ControlCenterCommand::OpenPortForwarding => {
                self.shared
                    .emit_control(PlayerControlEvent::OpenPortForwarding);
                PostActions::none()
            }
            ControlCenterCommand::Disconnect => self.handle_hud_button(HudButton::Disconnect),
        }
    }

    fn handle_hud_button(&mut self, btn: HudButton) -> PostActions {
        match btn {
            HudButton::SecurityShield => {
                self.hud_state.active_popover =
                    if self.hud_state.active_popover == HudPopoverKind::Security {
                        HudPopoverKind::None
                    } else {
                        HudPopoverKind::Security
                    };
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::StatsPopover => {
                self.hud_state.active_popover =
                    if self.hud_state.active_popover == HudPopoverKind::Stats {
                        HudPopoverKind::None
                    } else {
                        HudPopoverKind::Stats
                    };
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::DisplayTab => {
                PostActions::window(self.prepare_open_control_center_menu(true))
            }
            HudButton::VirtualDisplayToggle => {
                if self.hud_state.active_popover == HudPopoverKind::VirtualDisplay {
                    self.hud_state.active_popover = HudPopoverKind::None;
                } else {
                    self.hud_state.reset_vd_draft_from_live();
                    self.hud_state.active_popover = HudPopoverKind::VirtualDisplay;
                }
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverCyclePrivacyMode => {
                let next = match self.hud_state.privacy_mode {
                    PrivacyScreenMode::Off => PrivacyScreenMode::BlankScreen,
                    PrivacyScreenMode::BlankScreen => PrivacyScreenMode::CloseDisplay,
                    PrivacyScreenMode::CloseDisplay => PrivacyScreenMode::Off,
                };
                self.hud_state.privacy_mode = next;
                self.shared
                    .emit_control(PlayerControlEvent::SetPrivacyMode(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverToggleHostMuted => {
                let next = !self.hud_state.host_muted;
                self.hud_state.host_muted = next;
                self.shared
                    .emit_control(PlayerControlEvent::SetHostMuted(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverToggleAutoLock => {
                let next = !self.hud_state.auto_lock_on_disconnect;
                self.hud_state.auto_lock_on_disconnect = next;
                self.shared
                    .emit_control(PlayerControlEvent::SetAutoLockOnDisconnect(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverVdCycleResMode => {
                self.hud_state.vd_draft_mode = match self.hud_state.vd_draft_mode {
                    ResolutionMode::FollowController => ResolutionMode::FollowHost,
                    ResolutionMode::FollowHost => ResolutionMode::Custom,
                    ResolutionMode::Custom => ResolutionMode::FollowController,
                };
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverVdCycleCustomRes => {
                self.hud_state.vd_draft_mode = ResolutionMode::Custom;
                self.hud_state.vd_draft_preset_idx =
                    (self.hud_state.vd_draft_preset_idx + 1) % WIN_RES_PRESETS.len();
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverVdCycleFps => {
                self.hud_state.vd_draft_fps_idx =
                    (self.hud_state.vd_draft_fps_idx + 1) % WIN_FPS_PRESETS.len();
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverVdApply => {
                let mode = self.hud_state.vd_draft_mode;
                let (w, h) = if mode == ResolutionMode::Custom {
                    let p = WIN_RES_PRESETS[self.hud_state.vd_draft_preset_idx % WIN_RES_PRESETS.len()];
                    (p.0, p.1)
                } else {
                    (0, 0)
                };
                let fps = WIN_FPS_PRESETS[self.hud_state.vd_draft_fps_idx % WIN_FPS_PRESETS.len()];
                let vd = if self.hud_state.virtual_display_supported {
                    Some(true)
                } else {
                    None
                };
                self.hud_state.active_popover = HudPopoverKind::None;
                self.shared.emit_control(PlayerControlEvent::SetResolution {
                    mode,
                    width: w,
                    height: h,
                    virtual_display: vd,
                    fps: Some(fps),
                });
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::PopoverVdSwitchPhysical => {
                self.hud_state.active_popover = HudPopoverKind::None;
                self.shared.virtual_display.store(false, Ordering::Release);
                self.hud_state.virtual_display = false;
                self.shared
                    .emit_control(PlayerControlEvent::ToggleVirtualDisplay(false));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::ControlCenter | HudButton::FloatingBall => {
                PostActions::window(self.prepare_open_control_center_menu(false))
            }
            HudButton::AudioToggle => {
                let next = !self.shared.audio_enabled.load(Ordering::Acquire);
                self.shared.audio_enabled.store(next, Ordering::Release);
                self.shared
                    .emit_control(PlayerControlEvent::ToggleAudio(next));
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::ViewOnlyToggle => {
                let next = !self.shared.view_only.load(Ordering::Acquire);
                self.shared.view_only.store(next, Ordering::Release);
                let mut capture = CaptureAction::None;
                if next {
                    capture = self.release_mouse_capture_and_buttons(true);
                    self.last_sent_mouse_xy = None;
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                self.shared
                    .emit_control(PlayerControlEvent::ToggleViewOnly(next));
                self.apply_cursor_for_current_pos();
                self.mark_hud_dirty_and_schedule();
                PostActions::capture(capture)
            }
            HudButton::MouseLockToggle => {
                self.hud_state.active_popover = HudPopoverKind::None;
                PostActions::capture(self.handle_toggle_mouse_lock())
            }
            HudButton::SendCtrlAltDel => {
                self.hud_state.active_popover = HudPopoverKind::None;
                if !self.shared.view_only.load(Ordering::Acquire) {
                    self.shared.emit_control(PlayerControlEvent::SendCtrlAltDel);
                }
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::FullscreenToggle => {
                self.hud_state.active_popover = HudPopoverKind::None;
                PostActions::window(self.prepare_toggle_borderless_fullscreen())
            }
            HudButton::PopoverToggleStatsOverlay => {
                self.hud_state.show_stats = !self.hud_state.show_stats;
                self.ensure_hud_timer();
                self.mark_hud_dirty_and_schedule();
                PostActions::none()
            }
            HudButton::WindowMinimize => {
                self.hud_state.active_popover = HudPopoverKind::None;
                PostActions::window(WindowAction::MinimizeWindow)
            }
            HudButton::WindowMaximize => {
                self.hud_state.active_popover = HudPopoverKind::None;
                PostActions::window(WindowAction::ToggleMaximizeWindow)
            }
            HudButton::WindowClose => {
                self.shared.closed.store(true, Ordering::Release);
                let capture = self.release_mouse_capture_and_buttons(true);
                self.last_sent_mouse_xy = None;
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.shared.emit_control(PlayerControlEvent::WindowClosed);
                PostActions {
                    capture,
                    window: WindowAction::DestroyWindow,
                    dropped_files: None,
                }
            }
            HudButton::Disconnect => {
                self.shared.emit_control(PlayerControlEvent::Disconnect);
                self.shared.closed.store(true, Ordering::Release);
                let capture = self.release_mouse_capture_and_buttons(true);
                self.last_sent_mouse_xy = None;
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                PostActions {
                    capture,
                    window: WindowAction::DestroyWindow,
                    dropped_files: None,
                }
            }
        }
    }

    fn sync_hook_state(&mut self) {
        let capture = !self.hud_state.menu_open
            && should_install_keyboard_hook(
                self.focused,
                self.shared.closed.load(Ordering::Acquire),
                self.shared.view_only.load(Ordering::Acquire),
                self.fullscreen,
                self.input.is_mouse_locked(),
            );
        self.input.sync_keyboard_hook(capture);
    }

    fn client_to_dip(&self, px_x: i32, px_y: i32) -> (f32, f32, f32) {
        let safe_dpi = (self.dpi.max(96)) as f32;
        let scale = 96.0 / safe_dpi;
        (
            px_x as f32 * scale,
            px_y as f32 * scale,
            self.client_width as f32 * scale,
        )
    }

    fn client_dip_height(&self) -> f32 {
        let safe_dpi = (self.dpi.max(96)) as f32;
        self.client_height as f32 * 96.0 / safe_dpi
    }

    fn hit_test_interactive_hud(&self, dip_x: f32, dip_y: f32, dip_w: f32) -> Option<HudButton> {
        if self.fullscreen {
            if self.is_floating_ball_visible() {
                let dip_h = self.client_dip_height();
                let fb = FloatingBallLayout::compute(
                    dip_w,
                    dip_h,
                    self.hud_state.floating_ball_edge,
                    self.hud_state.floating_ball_percent,
                    self.hud_state.floating_ball_drag_pos,
                );
                if fb.ball.contains(dip_x, dip_y) {
                    return Some(HudButton::FloatingBall);
                }
            }
            return None;
        }
        let bar = HudLayout::compute(dip_w, self.input.is_mouse_locked());
        if self.hud_state.active_popover != HudPopoverKind::None {
            if let Some(pop) = PopoverLayout::compute(self.hud_state.active_popover, &bar, dip_w) {
                if pop.card.contains(dip_x, dip_y) {
                    return pop.hit_test_button(self.hud_state.active_popover, dip_x, dip_y);
                }
            }
        }
        bar.hit_test_button(dip_x, dip_y)
    }

    fn is_pointer_in_visible_hud(&self, px_x: i32, px_y: i32) -> bool {
        let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
        if self.fullscreen {
            if !self.is_floating_ball_visible() {
                return false;
            }
            if self.hud_state.floating_ball_dragging {
                return true;
            }
            let dip_h = self.client_dip_height();
            let fb = FloatingBallLayout::compute(
                dip_w,
                dip_h,
                self.hud_state.floating_ball_edge,
                self.hud_state.floating_ball_percent,
                self.hud_state.floating_ball_drag_pos,
            );
            return fb.ball.contains(dip_x, dip_y);
        }

        let bar_px = self.video_top_offset_px();
        if px_x >= 0
            && (px_x as u32) < self.client_width
            && px_y >= 0
            && (px_y as u32) < bar_px
        {
            return true;
        }
        if self.hud_state.active_popover != HudPopoverKind::None {
            let bar = HudLayout::compute(dip_w, self.input.is_mouse_locked());
            if let Some(pop) = PopoverLayout::compute(self.hud_state.active_popover, &bar, dip_w) {
                if pop.card.contains(dip_x, dip_y) {
                    return true;
                }
            }
        }
        false
    }

    fn map_client_point_to_video(&self, px_x: i32, px_y: i32) -> Option<MappedVideoPoint> {
        if self.client_width == 0 || self.client_height == 0 {
            return None;
        }
        let top_offset = self.video_top_offset_px();
        let video_view_h = self.client_height.saturating_sub(top_offset);
        if video_view_h == 0 {
            return None;
        }
        let vw = self.shared.video_width.load(Ordering::Acquire);
        let vh = self.shared.video_height.load(Ordering::Acquire);
        map_view_point_to_video(
            px_x as f64,
            (px_y - top_offset as i32) as f64,
            self.client_width as f64,
            video_view_h as f64,
            vw,
            vh,
        )
    }

    fn map_client_mouse_event(&self, px_x: i32, px_y: i32) -> Option<PlayerInputEvent> {
        if self.client_width == 0 || self.client_height == 0 {
            return None;
        }
        let top_offset = self.video_top_offset_px();
        let video_view_h = self.client_height.saturating_sub(top_offset);
        if video_view_h == 0 {
            return None;
        }
        let vw = self.shared.video_width.load(Ordering::Acquire);
        let vh = self.shared.video_height.load(Ordering::Acquire);
        Win32InputManager::map_absolute_mouse(
            px_x as f64,
            (px_y - top_offset as i32) as f64,
            self.client_width as f64,
            video_view_h as f64,
            vw,
            vh,
        )
    }

    fn is_point_inside_video(&self, px_x: i32, px_y: i32) -> bool {
        self.map_client_point_to_video(px_x, px_y)
            .is_some_and(|pt| pt.inside_video)
    }

    /// Updates the Win32 client cursor immediately:
    /// hides the local OS cursor over the active remote video canvas (preventing double cursors)
    /// and restores the arrow/hand cursor on the floating HUD, letterbox margins, unfocused state,
    /// or view-only mode.
    fn apply_cursor_for_point(&self, px_x: i32, px_y: i32) {
        let in_client = px_x >= 0
            && px_y >= 0
            && (px_x as u32) < self.client_width
            && (px_y as u32) < self.client_height;
        let in_visible_hud = in_client && self.is_pointer_in_visible_hud(px_x, px_y);
        let inside_video = in_client && self.is_point_inside_video(px_x, px_y);
        let hovered_toolbar_btn = self
            .hud_state
            .hovered_button
            .is_some_and(|btn| !btn.is_window_chrome());
        let desired = compute_desired_cursor(
            self.input.is_mouse_locked(),
            self.shared.view_only.load(Ordering::Acquire),
            self.focused,
            in_client,
            hovered_toolbar_btn,
            in_visible_hud,
            inside_video,
        );
        unsafe {
            match desired {
                DesiredCursor::Hidden => {
                    SetCursor(None);
                }
                DesiredCursor::Hand => {
                    SetCursor(Some(self.hand_cursor));
                }
                DesiredCursor::Arrow => {
                    SetCursor(Some(self.arrow_cursor));
                }
            }
        }
    }

    fn apply_cursor_for_current_pos(&self) {
        let mut pt = POINT::default();
        let ok = unsafe {
            GetCursorPos(&mut pt).is_ok() && ScreenToClient(self.hwnd, &mut pt).as_bool()
        };
        if ok {
            self.apply_cursor_for_point(pt.x, pt.y);
        } else {
            unsafe {
                if self.input.is_mouse_locked() {
                    SetCursor(None);
                } else {
                    SetCursor(Some(self.arrow_cursor));
                }
            }
        }
    }

    fn handle_abs_button_down(&mut self, button: u8, px_x: i32, px_y: i32) -> PostActions {
        if self.input.is_mouse_locked() {
            return PostActions::none();
        }
        if self.is_pointer_in_visible_hud(px_x, px_y) {
            if button != MOUSE_BUTTON_LEFT {
                let capture = self.mouse_state.on_hud_non_left_button_down(button);
                return PostActions::capture(capture);
            }
            let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
            let hit = self.hit_test_interactive_hud(dip_x, dip_y, dip_w);
            if hit == Some(HudButton::FloatingBall) {
                let dip_h = self.client_dip_height();
                let fb = FloatingBallLayout::compute(
                    dip_w,
                    dip_h,
                    self.hud_state.floating_ball_edge,
                    self.hud_state.floating_ball_percent,
                    self.hud_state.floating_ball_drag_pos,
                );
                self.hud_state.floating_ball_dragging = true;
                self.ball_drag_start_dip = Some((dip_x, dip_y));
                self.ball_origin_at_drag_start = Some((fb.ball.left, fb.ball.top));
                self.ball_did_drag = false;
                let capture = self.mouse_state.on_hud_lbutton_down(hit);
                return PostActions::capture(capture);
            }
            let capture = self.mouse_state.on_hud_lbutton_down(hit);
            if let Some(menu_btn @ (HudButton::ControlCenter | HudButton::DisplayTab)) = hit {
                return self
                    .handle_hud_button(menu_btn)
                    .with_fallback_capture(capture);
            }
            return PostActions::capture(capture);
        }
        if self.hud_state.active_popover != HudPopoverKind::None {
            self.hud_state.active_popover = HudPopoverKind::None;
            self.mark_hud_dirty_and_schedule();
        }
        let view_only = self.shared.view_only.load(Ordering::Acquire);
        let inside_video = self.is_point_inside_video(px_x, px_y);
        let (event, capture) = self
            .mouse_state
            .video_button_down(button, inside_video, view_only);
        if let Some(event) = event {
            if let Some(pos_ev) = self.map_client_mouse_event(px_x, px_y) {
                self.send_mouse_pos_immediate(pos_ev);
            }
            self.shared.emit_input(event);
        }
        PostActions::capture(capture)
    }

    fn handle_abs_button_up(&mut self, button: u8) -> CaptureAction {
        if self.input.is_mouse_locked() {
            return CaptureAction::None;
        }
        let (event, capture) = self.mouse_state.button_up(button);
        if let Some(event) = event {
            self.shared.emit_input(event);
        }
        capture
    }

    fn handle_message(
        &mut self,
        msg: u32,
        wparam: WPARAM,
        mut lparam: LPARAM,
    ) -> (Option<LRESULT>, PostActions) {
        match msg {
            WM_APP_PRESENT => {
                // Clear coalescing flag BEFORE reading `latest_frame` so any frame arriving
                // concurrently either gets picked up now or schedules another WM_APP_PRESENT.
                self.shared.present_pending.store(false, Ordering::Release);
                self.render_now(false);
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_APP_TELEMETRY => {
                self.sync_hud_state_from_shared();
                if self.hud_state.has_visible_overlay() {
                    self.mark_hud_dirty_and_schedule();
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_APP_SYNC_STATE => {
                let mut capture = CaptureAction::None;
                if self.shared.view_only.load(Ordering::Acquire) {
                    capture = self.release_mouse_capture_and_buttons(true);
                    self.last_sent_mouse_xy = None;
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                self.sync_hud_state_from_shared();
                self.apply_cursor_for_current_pos();
                if self.hud_state.has_visible_overlay() {
                    self.mark_hud_dirty_and_schedule();
                }
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_APP_CLOSE => {
                self.shared.closed.store(true, Ordering::Release);
                let capture = self.release_mouse_capture_and_buttons(true);
                self.last_sent_mouse_xy = None;
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                (
                    Some(LRESULT(0)),
                    PostActions {
                        capture,
                        window: WindowAction::DestroyWindow,
                        dropped_files: None,
                    },
                )
            }

            WM_APP_DRAIN_KEY_HOOK => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let chord = self
                    .input
                    .drain_hook_keys(view_only, |ev| shared.emit_input(ev));
                let actions = self.dispatch_chord_action(chord);
                (Some(LRESULT(0)), actions)
            }

            WM_APP_ESCAPE_CHORD => {
                let shared = Arc::clone(&self.shared);
                self.input
                    .on_hook_chord_triggered(KeyChordAction::Escape, |ev| shared.emit_input(ev));
                let actions = self.handle_escape_chord();
                (Some(LRESULT(0)), actions)
            }

            WM_APP_TOGGLE_MOUSE_LOCK => {
                let shared = Arc::clone(&self.shared);
                self.input
                    .on_hook_chord_triggered(KeyChordAction::ToggleMouseLock, |ev| {
                        shared.emit_input(ev)
                    });
                let capture = self.handle_toggle_mouse_lock();
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_APP_TOGGLE_FULLSCREEN => {
                let shared = Arc::clone(&self.shared);
                self.input.release_pressed_keys(|ev| shared.emit_input(ev));
                let action = self.prepare_toggle_borderless_fullscreen();
                (Some(LRESULT(0)), PostActions::window(action))
            }

            WM_APP_TOGGLE_FLOATING_BALL => {
                let shared = Arc::clone(&self.shared);
                self.input.release_pressed_keys(|ev| shared.emit_input(ev));
                self.toggle_hide_floating_ball_in_fullscreen();
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_NCHITTEST => {
                let def_ht = unsafe { DefWindowProcW(self.hwnd, msg, wparam, lparam) };
                let mut pt = POINT {
                    x: (lparam.0 & 0xFFFF) as i16 as i32,
                    y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                };
                if unsafe { ScreenToClient(self.hwnd, &mut pt) }.as_bool() {
                    let ht = classify_frameless_nchittest(
                        def_ht.0,
                        pt.x,
                        pt.y,
                        self.client_width,
                        self.client_height,
                        self.dpi,
                        self.fullscreen,
                        self.maximized,
                        self.input.is_mouse_locked(),
                    );
                    (Some(LRESULT(ht)), PostActions::none())
                } else {
                    (Some(def_ht), PostActions::none())
                }
            }

            WM_NCMOUSEMOVE => {
                self.mouse_state.on_pointer_leave();
                if self.hud_state.hovered_button.take().is_some() {
                    self.mark_hud_dirty_and_schedule();
                }
                (None, PostActions::none())
            }

            WM_NCLBUTTONDOWN => {
                if self.hud_state.active_popover != HudPopoverKind::None {
                    self.hud_state.active_popover = HudPopoverKind::None;
                    self.mark_hud_dirty_and_schedule();
                }
                (None, PostActions::none())
            }

            WM_MOVE => {
                if self.input.is_mouse_locked() {
                    self.input.update_clip_cursor(true);
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_SIZE => {
                let size_type = wparam.0 as u32;
                if size_type == SIZE_MINIMIZED {
                    self.client_width = 0;
                    self.client_height = 0;
                    return (Some(LRESULT(0)), PostActions::none());
                }
                self.maximized = !self.fullscreen && (size_type == SIZE_MAXIMIZED);
                self.hud_state.maximized = self.maximized;
                let new_w = (lparam.0 & 0xFFFF) as u32;
                let new_h = ((lparam.0 >> 16) & 0xFFFF) as u32;
                self.client_width = new_w;
                self.client_height = new_h;
                self.hud_state.maximized =
                    !self.fullscreen && unsafe { IsZoomed(self.hwnd).as_bool() };
                self.hud_state.active_popover = HudPopoverKind::None;
                if new_w > 0 && new_h > 0 {
                    if let Err(err) = self.renderer.resize(new_w, new_h) {
                        tracing::warn!("D3D11 SwapChain resize failed: {err}");
                    }
                    if self.input.is_mouse_locked() {
                        self.input.update_clip_cursor(true);
                    }
                    self.render_now(true);
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_DPICHANGED => {
                let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as u32;
                if new_dpi >= 96 {
                    self.dpi = new_dpi;
                    self.renderer.set_dpi(new_dpi as f32);
                }
                let suggested = if lparam.0 != 0 {
                    Some(unsafe { *(lparam.0 as *const RECT) })
                } else {
                    None
                };
                let (monitor_rect, current_rect) = if self.fullscreen {
                    let monitor = unsafe { MonitorFromWindow(self.hwnd, MONITOR_DEFAULTTONEAREST) };
                    let mut mi = MONITORINFO {
                        cbSize: size_of::<MONITORINFO>() as u32,
                        ..Default::default()
                    };
                    let mon = if unsafe { GetMonitorInfoW(monitor, &mut mi) }.as_bool() {
                        Some(mi.rcMonitor)
                    } else {
                        None
                    };
                    let mut cur = RECT::default();
                    let cur_opt = if unsafe { GetWindowRect(self.hwnd, &mut cur) }.is_ok() {
                        Some(cur)
                    } else {
                        None
                    };
                    (mon, cur_opt)
                } else {
                    (None, None)
                };

                if let Some(target_rect) =
                    decide_dpi_change_rect(self.fullscreen, suggested, monitor_rect, current_rect)
                {
                    let flags = if self.fullscreen {
                        SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_NOACTIVATE
                    } else {
                        SWP_NOZORDER | SWP_NOOWNERZORDER
                    };
                    (
                        Some(LRESULT(0)),
                        PostActions::window(WindowAction::SetWindowPos {
                            rect: target_rect,
                            flags,
                            render_after: true,
                        }),
                    )
                } else {
                    self.render_now(true);
                    (Some(LRESULT(0)), PostActions::none())
                }
            }

            WM_TIMER => {
                if wparam.0 == HUD_TIMER_ID {
                    let was_visible = self.is_floating_ball_visible();
                    let changed = self.hud_hover.step(HUD_TIMER_INTERVAL_MS as f32 / 1000.0);
                    self.ensure_hud_timer();
                    let now_visible = self.is_floating_ball_visible();
                    if was_visible != now_visible {
                        if !now_visible {
                            self.hud_state.hovered_button = None;
                            self.pointer_in_hud = false;
                        }
                        self.apply_cursor_for_current_pos();
                    }
                    if changed || self.hud_dirty {
                        self.mark_hud_dirty_and_schedule();
                    }
                } else if wparam.0 == CLOCK_TIMER_ID {
                    let elapsed = self.session_started_at.elapsed().as_secs();
                    if elapsed != self.hud_state.elapsed_secs {
                        self.hud_state.elapsed_secs = elapsed;
                        if self.is_bar_visible() || self.hud_state.show_stats {
                            self.mark_hud_dirty_and_schedule();
                        }
                    }
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_MOUSEMOVE => {
                // Coalesce consecutive WM_MOUSEMOVE messages without ever crossing over mouse
                // button clicks or wheel events (peek next in WM_MOUSEFIRST..=WM_MOUSELAST first).
                let mut next_msg = MSG::default();
                unsafe {
                    while PeekMessageW(
                        &mut next_msg,
                        Some(self.hwnd),
                        WM_MOUSEFIRST,
                        WM_MOUSELAST,
                        PM_NOREMOVE,
                    )
                    .as_bool()
                    {
                        if next_msg.message != WM_MOUSEMOVE {
                            break;
                        }
                        if !PeekMessageW(
                            &mut next_msg,
                            Some(self.hwnd),
                            WM_MOUSEMOVE,
                            WM_MOUSEMOVE,
                            PM_REMOVE,
                        )
                        .as_bool()
                        {
                            break;
                        }
                        lparam = next_msg.lParam;
                    }
                }

                if !self.tracking_mouse_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: self.hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe {
                        let _ = TrackMouseEvent(&mut tme);
                    }
                    self.tracking_mouse_leave = true;
                }

                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
                let dip_h = self.client_dip_height();

                // Active drag of the fullscreen Floating Ball: move freely and suppress remote input.
                if self.hud_state.floating_ball_dragging {
                    if let (Some((sx, sy)), Some((ox, oy))) =
                        (self.ball_drag_start_dip, self.ball_origin_at_drag_start)
                    {
                        let dx = dip_x - sx;
                        let dy = dip_y - sy;
                        if dx.abs() > 4.0 || dy.abs() > 4.0 {
                            self.ball_did_drag = true;
                        }
                        if self.ball_did_drag {
                            self.hud_state.floating_ball_drag_pos = Some((ox + dx, oy + dy));
                            self.mark_hud_dirty_and_schedule();
                        }
                    }
                    self.apply_cursor_for_point(px_x, px_y);
                    return (Some(LRESULT(0)), PostActions::none());
                }

                let locked = self.input.is_mouse_locked();
                let hover_changed = if !self.fullscreen {
                    false
                } else {
                    self.hud_hover.on_fullscreen_pointer_move(
                        dip_x,
                        dip_y,
                        dip_w,
                        dip_h,
                        self.hud_state.floating_ball_edge,
                        self.hud_state.floating_ball_percent,
                        locked,
                        self.hud_state.hide_floating_ball_in_fullscreen,
                    )
                };
                self.ensure_hud_timer();

                let new_hovered_btn = self.hit_test_interactive_hud(dip_x, dip_y, dip_w);
                self.pointer_in_hud = self.is_pointer_in_visible_hud(px_x, px_y);

                if new_hovered_btn != self.hud_state.hovered_button {
                    self.hud_state.hovered_button = new_hovered_btn;
                    self.mark_hud_dirty_and_schedule();
                } else if hover_changed {
                    self.mark_hud_dirty_and_schedule();
                }

                self.apply_cursor_for_point(px_x, px_y);

                if !locked
                    && !self.pointer_in_hud
                    && self.client_width > 0
                    && self.client_height > 0
                {
                    if let Some(pos_ev) = self.map_client_mouse_event(px_x, px_y) {
                        self.send_mouse_pos_immediate(pos_ev);
                    }
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_MOUSELEAVE => {
                self.tracking_mouse_leave = false;
                self.pointer_in_hud = false;
                self.mouse_state.on_pointer_leave();
                if !self.hud_state.menu_open {
                    self.hud_hover.on_pointer_leave();
                }
                if self.hud_state.hovered_button.take().is_some() {
                    self.mark_hud_dirty_and_schedule();
                }
                self.ensure_hud_timer();
                if !self.input.is_mouse_locked() {
                    unsafe {
                        SetCursor(Some(self.arrow_cursor));
                    }
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_CANCELMODE => {
                // DefWindowProc releases capture and cancels any active native menu.
                self.release_mouse_capture_and_buttons(false);
                (None, PostActions::none())
            }

            WM_CAPTURECHANGED => {
                // Capture lost externally (e.g. UAC prompt or Alt+Tab): flush any held remote
                // mouse buttons without re-calling ReleaseCapture.
                if lparam.0 != self.hwnd.0 as isize {
                    let _ = self.release_mouse_capture_and_buttons(false);
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let button = match msg {
                    WM_LBUTTONDOWN => MOUSE_BUTTON_LEFT,
                    WM_RBUTTONDOWN => MOUSE_BUTTON_RIGHT,
                    _ => MOUSE_BUTTON_MIDDLE,
                };
                let actions = self.handle_abs_button_down(button, px_x, px_y);
                (Some(LRESULT(0)), actions)
            }

            WM_LBUTTONUP => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if self.hud_state.floating_ball_dragging {
                    self.hud_state.floating_ball_dragging = false;
                    self.ball_drag_start_dip = None;
                    self.ball_origin_at_drag_start = None;
                    let did_drag = self.ball_did_drag;
                    self.ball_did_drag = false;
                    let capture = self.handle_abs_button_up(MOUSE_BUTTON_LEFT);
                    if did_drag {
                        let dip_w = self.client_to_dip(0, 0).2;
                        let dip_h = self.client_dip_height();
                        if let Some((bx, by)) = self.hud_state.floating_ball_drag_pos.take() {
                            let half = crate::sys_windows::hud_d2d::FLOATING_BALL_SIZE_DIP * 0.5;
                            let (edge, pct) = FloatingBallLayout::snap_for_center(
                                bx + half,
                                by + half,
                                dip_w,
                                dip_h,
                            );
                            self.hud_state.floating_ball_edge = edge;
                            self.hud_state.floating_ball_percent = pct;
                        }
                        self.hud_hover.nudge_reveal(2.0);
                        self.ensure_hud_timer();
                        self.mark_hud_dirty_and_schedule();
                        return (Some(LRESULT(0)), PostActions::capture(capture));
                    } else {
                        self.hud_state.floating_ball_drag_pos = None;
                        let action = self.prepare_open_control_center_menu(false);
                        return (
                            Some(LRESULT(0)),
                            PostActions::window(action).with_fallback_capture(capture),
                        );
                    }
                }
                let pressed_btn = self.mouse_state.pressed_hud_button;
                let capture = self.handle_abs_button_up(MOUSE_BUTTON_LEFT);
                if let Some(btn) = pressed_btn {
                    if !self.input.is_mouse_locked() && self.is_pointer_in_visible_hud(px_x, px_y) {
                        let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
                        if self.hit_test_interactive_hud(dip_x, dip_y, dip_w) == Some(btn) {
                            let actions = self.handle_hud_button(btn).with_fallback_capture(capture);
                            return (Some(LRESULT(0)), actions);
                        }
                    }
                }
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_RBUTTONUP => {
                let capture = self.handle_abs_button_up(MOUSE_BUTTON_RIGHT);
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_MBUTTONUP => {
                let capture = self.handle_abs_button_up(MOUSE_BUTTON_MIDDLE);
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_XBUTTONDOWN | WM_XBUTTONUP => {
                let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                let button = if xbtn == XBUTTON1 {
                    MOUSE_BUTTON_X1
                } else {
                    MOUSE_BUTTON_X2
                };
                let actions = if msg == WM_XBUTTONDOWN {
                    let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                    let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    self.handle_abs_button_down(button, px_x, px_y)
                } else {
                    PostActions::capture(self.handle_abs_button_up(button))
                };
                (Some(LRESULT(1)), actions)
            }

            WM_MOUSEWHEEL => {
                // Note: WM_MOUSEWHEEL lParam carries SCREEN coordinates, not client coordinates.
                let mut pt = POINT {
                    x: (lparam.0 & 0xFFFF) as i16 as i32,
                    y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                };
                let in_hud = if unsafe { ScreenToClient(self.hwnd, &mut pt) }.as_bool() {
                    self.is_pointer_in_visible_hud(pt.x, pt.y)
                } else {
                    self.pointer_in_hud
                };
                if !self.input.is_mouse_locked() && !in_hud {
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: delta,
                            horizontal: 0,
                        });
                    }
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_MOUSEHWHEEL => {
                let mut pt = POINT {
                    x: (lparam.0 & 0xFFFF) as i16 as i32,
                    y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                };
                let in_hud = if unsafe { ScreenToClient(self.hwnd, &mut pt) }.as_bool() {
                    self.is_pointer_in_visible_hud(pt.x, pt.y)
                } else {
                    self.pointer_in_hud
                };
                if !self.input.is_mouse_locked() && !in_hud {
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: 0,
                            horizontal: delta,
                        });
                    }
                }
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_INPUT => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let captured = &mut self.mouse_state.hud_captured_buttons;
                self.input
                    .handle_wm_input(lparam, view_only, captured, |ev| shared.emit_input(ev));
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_KEYDOWN | WM_SYSKEYDOWN => {
                // Local UU native HUD shortcuts: Ctrl+Alt+F (toggle fullscreen) & Ctrl+Alt+G (toggle fullscreen ball).
                let vk = wparam.0 as u16;
                if !self.input.is_mouse_locked()
                    && (vk == VK_F.0 || vk == VK_G.0)
                    && !is_wm_key_repeat(true, lparam.0)
                {
                    let ctrl = unsafe { GetKeyState(VK_CONTROL.0 as i32) } < 0;
                    let alt = unsafe { GetKeyState(VK_MENU.0 as i32) } < 0;
                    let shift = unsafe { GetKeyState(VK_SHIFT.0 as i32) } < 0;
                    if ctrl && alt && !shift {
                        let shared = Arc::clone(&self.shared);
                        self.input.release_pressed_keys(|ev| shared.emit_input(ev));
                        if vk == VK_F.0 {
                            return (
                                Some(LRESULT(0)),
                                PostActions::window(self.prepare_toggle_borderless_fullscreen()),
                            );
                        } else {
                            self.toggle_hide_floating_ball_in_fullscreen();
                            return (Some(LRESULT(0)), PostActions::none());
                        }
                    }
                }
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let chord = self
                    .input
                    .handle_wm_key(wparam, lparam, true, view_only, |ev| shared.emit_input(ev));
                let actions = self.dispatch_chord_action(chord);
                (Some(LRESULT(0)), actions)
            }

            WM_KEYUP | WM_SYSKEYUP => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let _ = self
                    .input
                    .handle_wm_key(wparam, lparam, false, view_only, |ev| shared.emit_input(ev));
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_SETFOCUS => {
                self.focused = true;
                self.sync_hook_state();
                self.apply_cursor_for_current_pos();
                (Some(LRESULT(0)), PostActions::none())
            }

            WM_KILLFOCUS => {
                self.focused = false;
                self.last_sent_mouse_xy = None;
                let capture = self.release_mouse_capture_and_buttons(true);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.apply_cursor_for_current_pos();
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_ACTIVATE => {
                let active_state = (wparam.0 & 0xFFFF) as u32;
                let capture = if active_state == WA_INACTIVE {
                    self.focused = false;
                    self.last_sent_mouse_xy = None;
                    let cap = self.release_mouse_capture_and_buttons(true);
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                    cap
                } else {
                    self.focused = true;
                    self.sync_hook_state();
                    CaptureAction::None
                };
                self.apply_cursor_for_current_pos();
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            WM_SETCURSOR => {
                let hit_test = (lparam.0 & 0xFFFF) as u32;
                if hit_test == HTCLIENT {
                    self.apply_cursor_for_current_pos();
                    return (Some(LRESULT(1)), PostActions::none());
                }
                (None, PostActions::none())
            }

            WM_DROPFILES => {
                let actions = match self.file_drop.on_wm_dropfiles(wparam) {
                    Some(payload) => PostActions::file_drop(payload.paths),
                    None => PostActions::none(),
                };
                (Some(LRESULT(0)), actions)
            }

            WM_CLOSE => {
                self.shared.closed.store(true, Ordering::Release);
                let capture = self.release_mouse_capture_and_buttons(true);
                self.last_sent_mouse_xy = None;
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.shared.emit_control(PlayerControlEvent::WindowClosed);
                (
                    Some(LRESULT(0)),
                    PostActions {
                        capture,
                        window: WindowAction::DestroyWindow,
                        dropped_files: None,
                    },
                )
            }

            WM_DESTROY => {
                self.file_drop.detach();
                if self.hud_timer_active {
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), HUD_TIMER_ID);
                    }
                    self.hud_timer_active = false;
                }
                if self.clock_timer_active {
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), CLOCK_TIMER_ID);
                    }
                    self.clock_timer_active = false;
                }
                self.last_sent_mouse_xy = None;
                let capture = self.release_mouse_capture_and_buttons(true);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                unsafe {
                    PostQuitMessage(0);
                }
                (Some(LRESULT(0)), PostActions::capture(capture))
            }

            _ => (None, PostActions::none()),
        }
    }
}

/// Safely borrows the `WindowRuntime` attached to `hwnd` (re-fetching `GWLP_USERDATA` each time
/// so destruction during an intervening Win32 API call can never trigger Use-After-Free).
unsafe fn with_runtime<F>(hwnd: HWND, f: F)
where
    F: FnOnce(&mut WindowRuntime),
{
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowRuntime>;
    if !ptr.is_null() {
        if let Ok(mut rt) = (*ptr).try_borrow_mut() {
            f(&mut rt);
        }
    }
}

/// Executes deferred Win32 API actions strictly outside any `&mut WindowRuntime` borrow.
unsafe fn execute_post_actions(hwnd: HWND, actions: PostActions) {
    match actions.capture {
        CaptureAction::None => {}
        CaptureAction::SetCapture => {
            let _ = SetCapture(hwnd);
        }
        CaptureAction::ReleaseCapture => {
            let _ = ReleaseCapture();
        }
    }

    match actions.window {
        WindowAction::None => {}
        WindowAction::DestroyWindow => {
            let _ = DestroyWindow(hwnd);
        }
        WindowAction::MinimizeWindow => {
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
        }
        WindowAction::ToggleMaximizeWindow => {
            let cmd = if IsZoomed(hwnd).as_bool() {
                SW_RESTORE
            } else {
                SW_MAXIMIZE
            };
            let _ = ShowWindow(hwnd, cmd);
        }
        WindowAction::SetWindowPos {
            rect,
            flags,
            render_after,
        } => {
            let _ = SetWindowPos(
                hwnd,
                None,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                flags,
            );
            if render_after {
                with_runtime(hwnd, |rt| rt.render_now(true));
            }
        }
        WindowAction::EnterFullscreen {
            new_style,
            monitor_rect,
        } => {
            apply_fullscreen_dwm_chrome(hwnd);
            SetWindowLongW(hwnd, GWL_STYLE, new_style);
            let _ = SetWindowPos(
                hwnd,
                None,
                monitor_rect.left,
                monitor_rect.top,
                monitor_rect.right - monitor_rect.left,
                monitor_rect.bottom - monitor_rect.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
            );
            with_runtime(hwnd, |rt| {
                rt.maximized = false;
                rt.hud_state.maximized = false;
                if rt.input.is_mouse_locked() {
                    rt.input.update_clip_cursor(true);
                }
                rt.sync_hook_state();
                rt.apply_cursor_for_current_pos();
                rt.render_now(true);
            });
        }
        WindowAction::ExitFullscreen {
            saved_style,
            saved_ex_style,
            saved_placement,
        } => {
            SetWindowLongW(hwnd, GWL_STYLE, saved_style);
            SetWindowLongW(hwnd, GWL_EXSTYLE, saved_ex_style);
            apply_windowed_dwm_chrome(hwnd);
            let _ = SetWindowPlacement(hwnd, &saved_placement);
            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
            );
            with_runtime(hwnd, |rt| {
                let zoomed = IsZoomed(hwnd).as_bool();
                rt.maximized = zoomed;
                rt.hud_state.maximized = zoomed;
                if rt.input.is_mouse_locked() {
                    rt.input.update_clip_cursor(true);
                }
                rt.sync_hook_state();
                rt.apply_cursor_for_current_pos();
                rt.render_now(true);
            });
        }
        WindowAction::OpenControlCenterMenu(snap) => {
            // Runs strictly AFTER dropping RefMut<WindowRuntime> so TrackPopupMenuEx's modal loop
            // can re-enter player_wnd_proc (WM_PAINT / WM_APP_PRESENT / WM_TIMER) without aliasing.
            let cmd_id = open_native_control_center_menu(hwnd, snap);
            let mut followup = PostActions::none();
            with_runtime(hwnd, |rt| {
                rt.hud_state.menu_open = false;
                rt.hud_state.hovered_button = None;
                if cmd_id != 0 && GetForegroundWindow() == hwnd {
                    rt.focused = true;
                }
                rt.sync_hook_state();
                if let Some(cmd) = ControlCenterCommand::from_menu_id(cmd_id) {
                    followup = rt.apply_control_center_command(cmd);
                }
                rt.ensure_hud_timer();
                rt.apply_cursor_for_current_pos();
                if matches!(followup.window, WindowAction::None) {
                    rt.mark_hud_dirty_and_schedule();
                }
            });
            if !followup.is_empty() {
                execute_post_actions(hwnd, followup);
            }
        }
    }

    if let Some(paths) = actions.dropped_files {
        let mut shared_opt = None;
        with_runtime(hwnd, |rt| {
            shared_opt = Some(Arc::clone(&rt.shared));
        });
        if let Some(shared) = shared_opt {
            shared.emit_file_drop(paths);
        }
    }
}

unsafe extern "system" fn player_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // Handle WM_NCCALCSIZE before GWLP_USERDATA is attached so initial CreateWindowExW geometry
    // and GetClientRect immediately eliminate the Win32 OS titlebar while preserving invisible
    // L/R/B resize borders, DWM drop shadow, Aero Snap bounds, and maximized work-area insets.
    if msg == WM_NCCALCSIZE && wparam.0 != 0 && lparam.0 != 0 {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION.0) != 0 {
            let nccsp = &mut *(lparam.0 as *mut NCCALCSIZE_PARAMS);
            let orig = nccsp.rgrc[0];
            let _ = DefWindowProcW(hwnd, msg, wparam, lparam);
            let is_maximized = IsZoomed(hwnd).as_bool();
            let frame_y = if is_maximized {
                let mut dpi_x = 96u32;
                let mut dpi_y = 96u32;
                let mon = MonitorFromRect(&orig, MONITOR_DEFAULTTONEAREST);
                let dpi = if GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y)
                    .is_ok()
                {
                    dpi_x.max(96)
                } else {
                    GetDpiForWindow(hwnd).max(96)
                };
                GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi)
                    + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
            } else {
                0
            };
            nccsp.rgrc[0].top =
                compute_frameless_nccalcsize_top(orig, nccsp.rgrc[0], is_maximized, frame_y);
            return LRESULT(0);
        }
    }

    // Enforce a clean DPI-scaled minimum window size so the unified 34px bar never crushes.
    if msg == WM_GETMINMAXINFO && lparam.0 != 0 {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION.0) != 0 {
            let dpi = GetDpiForWindow(hwnd).max(96) as f32;
            let scale = dpi / 96.0;
            let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = (MIN_WINDOW_WIDTH_DIP * scale).round() as i32;
            mmi.ptMinTrackSize.y = (MIN_WINDOW_HEIGHT_DIP * scale).round() as i32;
            return LRESULT(0);
        }
    }

    // Handle WM_ERASEBKGND without touching WindowRuntime (BeginPaint can send this synchronously).
    if msg == WM_ERASEBKGND {
        return LRESULT(1);
    }

    // Execute BeginPaint / EndPaint strictly OUTSIDE any &mut WindowRuntime borrow because
    // BeginPaint synchronously dispatches WM_NCPAINT / WM_ERASEBKGND.
    if msg == WM_PAINT {
        let mut ps = PAINTSTRUCT::default();
        let _ = BeginPaint(hwnd, &mut ps);
        let _ = EndPaint(hwnd, &ps);
        with_runtime(hwnd, |rt| rt.render_now(true));
        return LRESULT(0);
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowRuntime>;
    if !ptr.is_null() {
        if msg == WM_NCDESTROY {
            // Clear GWLP_USERDATA BEFORE freeing WindowRuntime so any subsequent message sees NULL.
            // Because DestroyWindow always runs via WindowAction after RefMut is dropped, zero
            // borrows of WindowRuntime are alive when WM_NCDESTROY runs.
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = Box::from_raw(ptr);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        let outcome = match (*ptr).try_borrow_mut() {
            Ok(mut runtime) => Some(runtime.handle_message(msg, wparam, lparam)),
            Err(_) => {
                tracing::warn!(
                    msg,
                    "Skipped unexpected re-entrant WindowRuntime borrow in player_wnd_proc"
                );
                None
            }
        };

        if let Some((result, actions)) = outcome {
            execute_post_actions(hwnd, actions);
            if let Some(res) = result {
                return res;
            }
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Spawns the dedicated Win32 UI thread, waits until HWND + D3D11 SwapChain are ready, and
/// returns `(hwnd_raw, shared_d3d11_device, thread_join_handle)`.
pub(crate) fn spawn_win32_ui_thread(
    shared: Arc<SharedWindowState>,
) -> Result<(isize, SendD3d11Device, JoinHandle<()>), NativePlayerError> {
    let (ready_tx, ready_rx) =
        mpsc::sync_channel::<Result<(isize, SendD3d11Device), NativePlayerError>>(1);

    let thread_shared = Arc::clone(&shared);
    let join_handle = thread::Builder::new()
        .name("lp-win-player-ui".to_string())
        .spawn(move || run_ui_thread(thread_shared, ready_tx))
        .map_err(|e| {
            NativePlayerError::InitFailed(format!("failed to spawn Win32 UI thread: {e}"))
        })?;

    match ready_rx.recv() {
        Ok(Ok((hwnd_raw, device))) => Ok((hwnd_raw, device, join_handle)),
        Ok(Err(err)) => {
            let _ = join_handle.join();
            Err(err)
        }
        Err(_) => {
            let _ = join_handle.join();
            Err(NativePlayerError::InitFailed(
                "Win32 UI thread exited unexpectedly before window creation".to_string(),
            ))
        }
    }
}

fn run_ui_thread(
    shared: Arc<SharedWindowState>,
    ready_tx: mpsc::SyncSender<Result<(isize, SendD3d11Device), NativePlayerError>>,
) {
    // Raise Windows system timer resolution to 1ms for the lifetime of the streaming window
    // (upstream moonlight-qt session.cpp:2081) so moonlight-common-c's 1ms mouse batching
    // sleep (`PltSleepMs(1)`) never stretches to 15.6ms.
    let _timer_resolution_guard = WinTimerResolutionGuard::acquire_1ms();

    // Enable Per-Monitor DPI Awareness V2 (ignore error if host process already locked DPI mode).
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    let hmodule = match unsafe { GetModuleHandleW(PCWSTR::null()) } {
        Ok(m) => m,
        Err(e) => {
            let _ = ready_tx.send(Err(NativePlayerError::InitFailed(format!(
                "GetModuleHandleW failed: {e}"
            ))));
            return;
        }
    };
    let hinstance = HINSTANCE(hmodule.0);

    let arrow_cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
    let hand_cursor = unsafe { LoadCursorW(None, IDC_HAND) }.unwrap_or(arrow_cursor);

    // Load the executable's embedded LinkPulse app icon (Tauri/winres embeds it at resource ID 32512)
    // so the native streaming window displays our brand icon instead of Windows' generic console icon.
    let load_app_icon = |size_px: i32| -> HICON {
        for res_id in [32512usize, 1usize] {
            if let Ok(handle) = unsafe {
                LoadImageW(
                    Some(hinstance),
                    PCWSTR(res_id as *const u16),
                    IMAGE_ICON,
                    size_px,
                    size_px,
                    LR_SHARED
                        | if size_px == 0 {
                            LR_DEFAULTSIZE
                        } else {
                            Default::default()
                        },
                )
            } {
                if !handle.0.is_null() {
                    return HICON(handle.0);
                }
            }
        }
        HICON::default()
    };
    let app_icon_big = load_app_icon(0);
    let app_icon_small = load_app_icon(16);

    let class_name = w!("LinkPulseNativePlayerWindow");
    REGISTER_CLASS_ONCE.call_once(|| unsafe {
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
            lpfnWndProc: Some(player_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon_big,
            hCursor: arrow_cursor,
            hbrBackground: Default::default(),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: class_name,
            hIconSm: app_icon_small,
        };
        let _ = RegisterClassExW(&wc);
    });

    let video_w = shared.video_width.load(Ordering::Acquire).max(640);
    let video_h = shared.video_height.load(Ordering::Acquire).max(360);

    // Size the window generously (~84% of the active monitor's work area, preserving aspect ratio)
    // using the monitor's real effective DPI so HiDPI titlebars/borders never clip the client area.
    let mut cursor = POINT { x: 0, y: 0 };
    let _ = unsafe { GetCursorPos(&mut cursor) };
    let monitor = unsafe { MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST) };
    let mut mi = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let work_rc = if unsafe { GetMonitorInfoW(monitor, &mut mi) }.as_bool() {
        mi.rcWork
    } else {
        RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        }
    };
    let mut dpi_x = 96u32;
    let mut dpi_y = 96u32;
    let monitor_dpi = if unsafe {
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y)
    }
    .is_ok()
    {
        dpi_x.max(96)
    } else {
        96
    };
    let (pos_x, pos_y, outer_w, outer_h) =
        compute_initial_window_rect(work_rc, video_w, video_h, monitor_dpi);

    let title_str = if shared.device_name.is_empty() {
        "瞬连 LinkPulse".to_string()
    } else {
        format!("瞬连 LinkPulse — {}", shared.device_name)
    };
    let title_utf16: Vec<u16> = title_str.encode_utf16().chain(std::iter::once(0)).collect();

    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            PCWSTR(title_utf16.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            pos_x,
            pos_y,
            outer_w,
            outer_h,
            None,
            None,
            Some(hinstance),
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            let _ = ready_tx.send(Err(NativePlayerError::InitFailed(format!(
                "CreateWindowExW failed: {e}"
            ))));
            return;
        }
    };

    // Apply Windows 11 DWM frameless light chrome (rounded corners, border tint, drop shadow)
    // and force a frame recalculation BEFORE querying GetClientRect for the D3D11 SwapChain.
    unsafe {
        apply_windowed_dwm_chrome(hwnd);
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let mut client_rc = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut client_rc) };
    let client_w = (client_rc.right - client_rc.left).max(1) as u32;
    let client_h = (client_rc.bottom - client_rc.top).max(1) as u32;

    let shared_for_present = Arc::clone(&shared);
    let renderer = match D3d11Renderer::new_with_control(
        hwnd,
        client_w,
        client_h,
        dpi as f32,
        Arc::clone(&shared.rendered_frames),
        Arc::clone(&shared.first_frame_presented),
        Some(Arc::new(move |ev| shared_for_present.emit_control(ev))),
    ) {
        Ok(r) => r,
        Err(err) => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    // Enable native Explorer drag-and-drop (`DragAcceptFiles(hwnd, true)`) via the
    // `NativeFileDropTarget` abstraction so future OLE `IDropTarget` upgrades stay drop-in.
    let file_drop: Box<dyn NativeFileDropTarget> = Box::new(WmDropFilesTarget::attach(hwnd));

    let shared_device = renderer.shared_device();
    if let Ok(mut guard) = shared.active_device.lock() {
        *guard = Some(shared_device.clone());
    }

    let mut hud_state = HudRenderState::new(
        shared.device_name.clone(),
        shared.video_width.load(Ordering::Acquire),
        shared.video_height.load(Ordering::Acquire),
        shared.fps.load(Ordering::Acquire),
        shared.view_only.load(Ordering::Acquire),
    );
    hud_state.virtual_display = shared.virtual_display.load(Ordering::Acquire);

    let hud_hover = HudHoverController::new();

    let mut runtime = WindowRuntime {
        hwnd,
        shared: Arc::clone(&shared),
        renderer,
        input: Win32InputManager::new(hwnd),
        file_drop,
        mouse_state: AbsoluteMouseState::new(),
        hud_hover,
        hud_state,
        hud_dirty: true,
        current_frame: None,
        client_width: client_w,
        client_height: client_h,
        dpi,
        fullscreen: false,
        maximized: unsafe { IsZoomed(hwnd).as_bool() },
        saved_placement: WINDOWPLACEMENT::default(),
        saved_style: 0,
        saved_ex_style: 0,
        hud_timer_active: false,
        clock_timer_active: false,
        session_started_at: Instant::now(),
        last_sent_mouse_xy: None,
        tracking_mouse_leave: false,
        pointer_in_hud: false,
        focused: false,
        arrow_cursor,
        hand_cursor,
        ball_drag_start_dip: None,
        ball_origin_at_drag_start: None,
        ball_did_drag: false,
    };
    runtime.ensure_hud_timer();
    let runtime_ptr = Box::into_raw(Box::new(RefCell::new(runtime)));

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, runtime_ptr as isize);
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        // Perform initial canvas/HUD present immediately so window shows cleanly.
        if !shared.present_pending.swap(true, Ordering::AcqRel) {
            let _ = PostMessageW(Some(hwnd), WM_APP_PRESENT, WPARAM(0), LPARAM(0));
        }
    }

    let _ = ready_tx.send(Ok((hwnd.0 as isize, shared_device)));

    // Input-prioritized Win32 UI message loop: before presenting a frame, drain all pending
    // raw input, keyboard, and mouse messages so high-FPS rendering never starves pointer/key input.
    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_APP_PRESENT && !drain_priority_input_messages() {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Drains all queued `WM_INPUT`, `WM_KEYFIRST..=WM_KEYLAST`, hook chord messages, and
/// `WM_MOUSEFIRST..=WM_MOUSELAST` ahead of `WM_APP_PRESENT`.
/// Returns `false` if `WM_QUIT` was observed.
fn drain_priority_input_messages() -> bool {
    let mut input_msg = MSG::default();
    for _ in 0..256 {
        let mut drained_any = false;
        unsafe {
            while PeekMessageW(&mut input_msg, None, WM_INPUT, WM_INPUT, PM_REMOVE).as_bool() {
                if input_msg.message == WM_QUIT {
                    PostQuitMessage(input_msg.wParam.0 as i32);
                    return false;
                }
                DispatchMessageW(&input_msg);
                drained_any = true;
            }
            while PeekMessageW(&mut input_msg, None, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE).as_bool() {
                if input_msg.message == WM_QUIT {
                    PostQuitMessage(input_msg.wParam.0 as i32);
                    return false;
                }
                let _ = TranslateMessage(&input_msg);
                DispatchMessageW(&input_msg);
                drained_any = true;
            }
            while PeekMessageW(
                &mut input_msg,
                None,
                WM_APP_DRAIN_KEY_HOOK,
                WM_APP_TOGGLE_FLOATING_BALL,
                PM_REMOVE,
            )
            .as_bool()
            {
                if input_msg.message == WM_QUIT {
                    PostQuitMessage(input_msg.wParam.0 as i32);
                    return false;
                }
                DispatchMessageW(&input_msg);
                drained_any = true;
            }
            while PeekMessageW(&mut input_msg, None, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE)
                .as_bool()
            {
                if input_msg.message == WM_QUIT {
                    PostQuitMessage(input_msg.wParam.0 as i32);
                    return false;
                }
                DispatchMessageW(&input_msg);
                drained_any = true;
            }
        }
        if !drained_any {
            break;
        }
    }
    true
}

/// Computes centered outer window geometry `(x, y, width, height)` fitting ~84% of `work_rc`
/// while preserving video aspect ratio below the DPI-scaled 40 DIP UU fused top bar and adding only
/// the left/right/bottom invisible resize borders kept by `WM_NCCALCSIZE` (zero OS caption height).
pub(crate) fn compute_initial_window_rect(
    work_rc: RECT,
    video_w: u32,
    video_h: u32,
    monitor_dpi: u32,
) -> (i32, i32, i32, i32) {
    let safe_dpi = monitor_dpi.max(96);
    let safe_vw = video_w.max(640) as f64;
    let safe_vh = video_h.max(360) as f64;
    let work_w = (work_rc.right - work_rc.left).max(960) as f64;
    let work_h = (work_rc.bottom - work_rc.top).max(600) as f64;
    let max_client_w = (work_w * 0.84).max(960.0);
    let max_client_h = (work_h * 0.84).max(540.0);
    let fit_scale = (max_client_w / safe_vw).min(max_client_h / safe_vh);
    let init_video_w = (safe_vw * fit_scale).round().max(640.0) as i32;
    let init_video_h = (safe_vh * fit_scale).round().max(360.0) as i32;
    let top_bar_px = compute_top_bar_offset_px(work_h as u32, safe_dpi as f32) as i32;

    let mut win_rect = RECT {
        left: 0,
        top: 0,
        right: init_video_w,
        bottom: init_video_h + top_bar_px,
    };
    unsafe {
        let _ = AdjustWindowRectExForDpi(
            &mut win_rect,
            WS_OVERLAPPEDWINDOW,
            false,
            WINDOW_EX_STYLE(0),
            safe_dpi,
        );
    }
    // `WM_NCCALCSIZE` eliminates the OS caption bar completely (`top = original_top`) while
    // keeping `DefWindowProcW`'s invisible L/R/B resize borders.
    win_rect.top = 0;

    let outer_w = (win_rect.right - win_rect.left)
        .min(work_rc.right - work_rc.left)
        .max(640);
    let outer_h = (win_rect.bottom - win_rect.top)
        .min(work_rc.bottom - work_rc.top)
        .max(400);
    let pos_x = work_rc.left + ((work_rc.right - work_rc.left) - outer_w) / 2;
    let pos_y = work_rc.top + ((work_rc.bottom - work_rc.top) - outer_h) / 2;
    (pos_x, pos_y, outer_w, outer_h)
}

/// Decides which window rectangle (if any) to apply on `WM_DPICHANGED`.
///
/// In borderless fullscreen mode, Windows' suggested windowed `RECT` MUST be ignored so a DPI
/// change never pops the player out of its fullscreen monitor rectangle.
pub(crate) fn decide_dpi_change_rect(
    fullscreen: bool,
    suggested: Option<RECT>,
    monitor_rect: Option<RECT>,
    current_rect: Option<RECT>,
) -> Option<RECT> {
    if fullscreen {
        let mon = monitor_rect?;
        if current_rect.is_some_and(|cur| {
            cur.left == mon.left
                && cur.top == mon.top
                && cur.right == mon.right
                && cur.bottom == mon.bottom
        }) {
            None
        } else {
            Some(mon)
        }
    } else {
        suggested
    }
}

/// Computes a comfortable initial windowed client size preserving the remote stream aspect ratio.
#[allow(dead_code)]
pub(crate) fn compute_initial_client_size(video_w: u32, video_h: u32) -> (u32, u32) {
    const MAX_W: f64 = 1280.0;
    const MAX_H: f64 = 800.0;
    let vw = video_w.max(320) as f64;
    let vh = video_h.max(240) as f64;
    let scale = (MAX_W / vw).min(MAX_H / vh).min(1.0);
    let w = (vw * scale).round().max(640.0) as u32;
    let h = (vh * scale).round().max(360.0) as u32;
    (w, h)
}

/// Posts a custom `WM_APP_*` message asynchronously to the Win32 UI thread.
pub(crate) fn post_ui_message(hwnd_raw: isize, msg: u32) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        let _ = PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_idle(mouse: &AbsoluteMouseState) {
        assert_eq!(mouse.pressed_hud_button, None);
        assert_eq!(mouse.hud_captured_buttons, 0);
        assert!(!mouse.swallow_next_lbutton_up);
        assert!(!mouse.captured);
        assert_eq!(mouse.pressed_mask, 0);
    }

    fn assert_remote_click(mouse: &mut AbsoluteMouseState) {
        let button = MOUSE_BUTTON_LEFT;
        let (down, capture) = mouse.video_button_down(button, true, false);
        assert_eq!(capture, CaptureAction::SetCapture);
        assert_eq!(
            down,
            Some(PlayerInputEvent::MouseButton {
                button,
                pressed: true,
            })
        );
        let (up, release) = mouse.button_up(button);
        assert_eq!(release, CaptureAction::ReleaseCapture);
        assert_eq!(
            up,
            Some(PlayerInputEvent::MouseButton {
                button,
                pressed: false,
            })
        );
        assert_idle(mouse);
    }

    #[test]
    fn capture_loss_cancels_hud_press_before_next_remote_click() {
        let mut mouse = AbsoluteMouseState::new();
        let hit = Some(HudButton::AudioToggle);
        assert_eq!(mouse.on_hud_lbutton_down(hit), CaptureAction::SetCapture);
        mouse.on_pointer_leave();
        assert_eq!(mouse.pressed_hud_button, hit);
        assert_eq!(mouse.hud_captured_buttons, 1 << MOUSE_BUTTON_LEFT);
        assert!(mouse.swallow_next_lbutton_up && mouse.captured);

        // WM_CAPTURECHANGED flushes state without issuing a second ReleaseCapture.
        let (events, was_captured) = mouse.release_all();
        assert!(was_captured && events.is_empty());
        assert_idle(&mouse);
        assert_remote_click(&mut mouse);
    }

    #[test]
    fn hud_button_and_blank_bar_release_locally() {
        for hit in [Some(HudButton::WindowMinimize), None] {
            let mut mouse = AbsoluteMouseState::new();
            assert_eq!(mouse.on_hud_lbutton_down(hit), CaptureAction::SetCapture);
            assert_eq!(mouse.pressed_hud_button, hit);
            assert_eq!(
                mouse.button_up(MOUSE_BUTTON_LEFT),
                (None, CaptureAction::ReleaseCapture)
            );
            assert_idle(&mouse);
            assert_remote_click(&mut mouse);
        }
    }

    #[test]
    fn non_left_hud_capture_survives_leave_and_cancels_cleanly() {
        for button in [
            MOUSE_BUTTON_RIGHT,
            MOUSE_BUTTON_MIDDLE,
            MOUSE_BUTTON_X1,
            MOUSE_BUTTON_X2,
        ] {
            let mut mouse = AbsoluteMouseState::new();
            assert_eq!(
                mouse.on_hud_non_left_button_down(button),
                CaptureAction::SetCapture
            );
            mouse.on_pointer_leave();
            assert_eq!(
                mouse.button_up(button),
                (None, CaptureAction::ReleaseCapture)
            );
            assert_idle(&mouse);
            assert_remote_click(&mut mouse);

            assert_eq!(
                mouse.on_hud_non_left_button_down(button),
                CaptureAction::SetCapture
            );
            assert_eq!(mouse.release_all(), (vec![], true));
            assert_idle(&mouse);

            assert_eq!(
                mouse.on_hud_non_left_button_down(button),
                CaptureAction::SetCapture
            );
            assert_eq!(
                mouse.video_button_down(MOUSE_BUTTON_LEFT, true, false).1,
                CaptureAction::None
            );
            assert_eq!(mouse.button_up(MOUSE_BUTTON_LEFT).1, CaptureAction::None);
            assert_eq!(
                mouse.button_up(button),
                (None, CaptureAction::ReleaseCapture)
            );
            assert_idle(&mouse);
        }
    }

    #[test]
    fn control_center_leaves_next_remote_click_unsuppressed() {
        let mut mouse = AbsoluteMouseState::new();
        mouse.mark_hud_lbutton_down();
        mouse.hud_captured_buttons |= 1 << MOUSE_BUTTON_RIGHT;
        assert_eq!(
            mouse.on_hud_lbutton_down(Some(HudButton::ControlCenter)),
            CaptureAction::None
        );
        // The modal menu consumed the up. No WM_LBUTTONUP reaches this window.
        assert_idle(&mouse);
        assert_remote_click(&mut mouse);
    }

    #[test]
    fn uncaptured_leave_clears_hud_suppression() {
        let mut mouse = AbsoluteMouseState::new();
        mouse.hud_captured_buttons = 1 << MOUSE_BUTTON_RIGHT;
        mouse.mark_hud_lbutton_down();
        mouse.on_pointer_leave();
        assert_idle(&mouse);
    }

    #[test]
    fn mixed_hud_and_remote_presses_hold_capture_until_last_release() {
        for remote_first in [true, false] {
            let mut mouse = AbsoluteMouseState::new();
            let left = MOUSE_BUTTON_LEFT;
            let right = MOUSE_BUTTON_RIGHT;
            assert_eq!(
                mouse.video_button_down(right, true, false).1,
                CaptureAction::SetCapture
            );
            assert_eq!(mouse.on_hud_lbutton_down(None), CaptureAction::None);
            let (first, last) = if remote_first {
                (right, left)
            } else {
                (left, right)
            };
            let (first_event, capture) = mouse.button_up(first);
            assert_eq!(capture, CaptureAction::None);
            assert!(mouse.captured);
            let (last_event, release) = mouse.button_up(last);
            assert_eq!(release, CaptureAction::ReleaseCapture);
            let remote_up = Some(PlayerInputEvent::MouseButton {
                button: right,
                pressed: false,
            });
            assert_eq!(first_event, if remote_first { remote_up } else { None });
            assert_eq!(last_event, if remote_first { None } else { remote_up });
            assert_idle(&mouse);
        }
    }
}
