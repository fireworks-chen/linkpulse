//! Direct2D 1.1 + DirectWrite native UU/macOS-aligned streaming window chrome drawn directly
//! onto the D3D11 SwapChain backbuffer (zero `WS_EX_LAYERED`, zero WebView2).
//!
//! Layout & visual design (1:1 UU Remote & macOS parity + compatible Windows window controls):
//! 1. **Windowed Mode — 40 DIP Fused Top Bar (`#ECEEF2`, bottom 1px hairline `#DCDFE6`)**:
//!    - Permanently docked at `y = 0..40 DIP` (integrated into the window via `WM_NCCALCSIZE` +
//!      `WM_NCHITTEST` `HTCAPTION` so there is zero double OS titlebar while keeping full native
//!      drag, resize, Aero Snap, Win11 rounded corners, and DWM shadow).
//!    - Left: blue LinkPulse `LP` badge + device name + Security Shield button (toggles in-window
//!      Security Status card) + Chrome/UU-style white bottom-docked active Display Tab (`显示屏 1`
//!      / `虚拟屏`) + `+` Virtual Display quick toggle + 3-bar signal strength & monospace `HH:MM:SS`
//!      timer (toggles in-window Network Stats detail card).
//!    - Right: conditional `解锁鼠标` pill (when locked) + Audio mute/unmute icon + `控制中心`
//!      button (opens native cascading Win32 `TrackPopupMenuEx`) + vertical hairline divider +
//!      native-compatible Windows caption controls (`—` minimize, `☐`/`❐` maximize/restore,
//!      `✕` close with `#C42B1C` red hover).
//! 2. **Fullscreen Mode — Draggable Edge-Snapping `44×44` Dark Floating Ball (`FloatingBall`)**:
//!    - The 40 DIP top bar hides completely (`video_top_offset_px == 0`, video fills 100%).
//!    - A translucent dark `44×44` floating control ball snaps to Top/Left/Right edges (default
//!      top-right `92%`), briefly reveals on fullscreen entry, then smoothly auto-tucks to
//!      `opacity == 0.0` (zero Direct2D draw cost, preserving Windows DWM DirectFlip).
//!    - Edge hover (or `Ctrl+Alt+G` toggle) wakes the ball; clicking opens the exact same native
//!      cascading `控制中心` menu.
//! 3. **Optional Bottom-Right Network Stats Overlay (`StatisticsBall`, toggled via `控制中心 -> 更多`)**:
//!    - Compact dark translucent monospace card (`rgba(18, 20, 26, 0.80)`, `8px` radius, `14 DIP`
//!      from bottom-right corner, `Consolas` `11 DIP`), strictly click-through.
//!
//! Architectural invariants:
//! - NEVER creates a `WS_EX_LAYERED` child/floating window (preserves DWM DirectFlip).
//! - NEVER uses WebView2.
//! - Zero Direct2D `BeginDraw` overhead in fullscreen when floating ball is tucked and stats
//!   overlay is disabled.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

use windows::core::{w, Interface};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Bitmap1, ID2D1Device, ID2D1DeviceContext, ID2D1Factory1, ID2D1Image,
    ID2D1SolidColorBrush, ID2D1StrokeStyle, D2D1_ANTIALIAS_MODE_ALIASED,
    D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
    D2D1_BITMAP_OPTIONS_CANNOT_DRAW, D2D1_BITMAP_OPTIONS_TARGET, D2D1_BITMAP_PROPERTIES1,
    D2D1_DEVICE_CONTEXT_OPTIONS_NONE, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteFontCollection, IDWriteTextFormat,
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_MEDIUM, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL,
    DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_WORD_WRAPPING_NO_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::{IDXGIDevice, IDXGISurface, IDXGISwapChain1};

use crate::sys_windows::input_raw::{ESCAPE_SHORTCUT, MOUSE_LOCK_SHORTCUT};
use crate::{
    CodecPreference, ColorMode, NativePlayerError, NativeStreamState, NativeVideoCodec,
    PrivacyScreenMode, ResolutionMode, StreamQualityMode,
};

pub const WIN_RES_PRESETS: &[(u32, u32, &str)] = &[
    (3840, 2160, "3840×2160 (4K)"),
    (2560, 1600, "2560×1600 (16:10)"),
    (2560, 1440, "2560×1440 (2K)"),
    (1920, 1200, "1920×1200 (16:10)"),
    (1920, 1080, "1920×1080 (1080P)"),
    (1600, 900, "1600×900"),
    (1280, 720, "1280×720 (720P)"),
];

pub const WIN_FPS_PRESETS: &[u32] = &[30, 60, 90, 120, 144, 240];

/// Canonical HUD display badge for the mouse-lock toggle shortcut, sourced directly from
/// `input_raw::MOUSE_LOCK_SHORTCUT` (`Ctrl+Alt+Shift+M/Z`).
pub fn mouse_lock_shortcut_badge() -> String {
    format!("锁定({})", MOUSE_LOCK_SHORTCUT.label)
}

/// Canonical HUD display badge for the escape/disconnect shortcut, sourced directly from
/// `input_raw::ESCAPE_SHORTCUT` (`Ctrl+Alt+Shift+Q`).
pub fn escape_shortcut_badge() -> String {
    format!("逃生({})", ESCAPE_SHORTCUT.label)
}

/// Formats session elapsed seconds as UU-style `HH:MM:SS` (e.g. `00:02:41`).
pub fn format_elapsed_duration(elapsed_secs: u64) -> String {
    let hours = elapsed_secs / 3600;
    let mins = (elapsed_secs % 3600) / 60;
    let secs = elapsed_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

/// Formats stream dimensions in UU `StatisticsBall` style (`1080P`, `1440P`, `2160P`, or `{w}×{h}`).
pub fn format_resolution_badge(width: u32, height: u32) -> String {
    match height {
        480 | 720 | 900 | 1080 | 1200 | 1440 | 1600 | 2160 => format!("{height}P"),
        h if h > 0 && width > 0 => format!("{width}×{height}"),
        h if h > 0 => format!("{h}P"),
        _ => "--".to_string(),
    }
}

/// Converts the 40 DIP fused top bar height into physical client pixels clamped safely below `client_h_px`.
#[inline]
pub fn compute_top_bar_offset_px(client_h_px: u32, dpi: f32) -> u32 {
    if client_h_px <= 1 {
        return 0;
    }
    let px = (UU_TOP_BAR_HEIGHT_DIP * dpi.max(96.0) / 96.0).round() as u32;
    px.min(client_h_px.saturating_sub(1))
}

#[inline]
pub(crate) fn top_bar_hairline_height_dip(dpi: f32) -> f32 {
    96.0 / dpi.max(96.0)
}

/// Use the same rounded and height-limited pixel boundary as the D3D11 viewport.
#[inline]
pub(crate) fn docked_bar_bottom_dip(state: &HudRenderState, client_h_px: u32, dpi: f32) -> f32 {
    state.video_top_offset_px(client_h_px, dpi) as f32 * (96.0 / dpi.max(96.0))
}

/// Height of the UU/macOS-aligned fused top titlebar in DIPs.
pub const UU_TOP_BAR_HEIGHT_DIP: f32 = 40.0;

/// Width & height of the fullscreen draggable floating control ball in DIPs.
pub const FLOATING_BALL_SIZE_DIP: f32 = 44.0;

/// Edge hover trigger band in DIPs for waking the fullscreen floating ball.
pub const HUD_TRIGGER_ZONE_DIP: f32 = 10.0;

/// Expanded keep-open band in DIPs in fullscreen.
pub const HUD_KEEP_OPEN_ZONE_DIP: f32 = 58.0;

/// Margin from the bottom-right viewport edges for the `StatisticsBall` network stats overlay.
pub const STATS_OVERLAY_MARGIN_DIP: f32 = 14.0;

/// Width of each Windows caption button (`—`, `☐`/`❐`, `✕`) in DIPs.
pub const WIN_CAPTION_BUTTON_WIDTH_DIP: f32 = 42.0;

/// Interactive hit-testable controls across the 40 DIP fused bar, popovers, and fullscreen ball.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudButton {
    SecurityShield,
    DisplayTab,
    VirtualDisplayToggle,
    StatsPopover,
    ControlCenter,
    AudioToggle,
    ViewOnlyToggle,
    MouseLockToggle,
    SendCtrlAltDel,
    FullscreenToggle,
    Disconnect,
    FloatingBall,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    PopoverToggleStatsOverlay,
    PopoverCyclePrivacyMode,
    PopoverToggleHostMuted,
    PopoverToggleAutoLock,
    PopoverVdCycleResMode,
    PopoverVdCycleCustomRes,
    PopoverVdCycleFps,
    PopoverVdApply,
    PopoverVdSwitchPhysical,
}

/// Active in-window floating popover card anchored below the 40 DIP top bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudPopoverKind {
    None,
    Security,
    VirtualDisplay,
    Stats,
}

/// Screen edge to which the fullscreen Floating Ball snaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatingBallEdge {
    Top,
    Left,
    Right,
}

impl HudButton {
    /// Returns `true` for far-right native window caption buttons (`—`, `☐`/`❐`, `✕`).
    #[inline]
    pub const fn is_window_chrome(self) -> bool {
        matches!(
            self,
            Self::WindowMinimize | Self::WindowMaximize | Self::WindowClose
        )
    }
}

/// Axis-aligned rectangle in DIPs (top-left origin).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HudRect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl HudRect {
    #[inline]
    pub const fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    #[inline]
    pub const fn empty() -> Self {
        Self::new(0.0, 0.0, 0.0, 0.0)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    #[inline]
    pub fn width(&self) -> f32 {
        (self.right - self.left).max(0.0)
    }

    #[inline]
    pub fn height(&self) -> f32 {
        (self.bottom - self.top).max(0.0)
    }

    #[inline]
    pub fn contains(&self, x: f32, y: f32) -> bool {
        !self.is_empty() && x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    #[inline]
    fn to_d2d(self) -> D2D_RECT_F {
        D2D_RECT_F {
            left: self.left,
            top: self.top,
            right: self.right,
            bottom: self.bottom,
        }
    }
}

/// Pure DIP geometry helper for the fullscreen `44×44` edge-snapping Floating Ball.
#[derive(Debug, Clone, Copy)]
pub struct FloatingBallLayout {
    pub ball: HudRect,
}

impl FloatingBallLayout {
    /// Computes the `44×44` DIP rectangle for the floating ball on its snapped edge
    /// (or at an explicit drag top-left position when actively dragged).
    pub fn compute(
        dip_w: f32,
        dip_h: f32,
        edge: FloatingBallEdge,
        edge_percent: f32,
        drag_pos: Option<(f32, f32)>,
    ) -> Self {
        let sz = FLOATING_BALL_SIZE_DIP;
        let max_x = (dip_w - sz - 4.0).max(4.0);
        let max_y = (dip_h - sz - 4.0).max(4.0);
        let (x, y) = if let Some((dx, dy)) = drag_pos {
            (dx.clamp(4.0, max_x), dy.clamp(4.0, max_y))
        } else {
            let pct = edge_percent.clamp(0.06, 0.94);
            match edge {
                FloatingBallEdge::Top => {
                    let cx = (dip_w * pct - sz * 0.5).clamp(12.0, (dip_w - sz - 12.0).max(12.0));
                    (cx, 4.0)
                }
                FloatingBallEdge::Left => {
                    let cy = (dip_h * pct - sz * 0.5).clamp(16.0, (dip_h - sz - 16.0).max(16.0));
                    (4.0, cy)
                }
                FloatingBallEdge::Right => {
                    let cy = (dip_h * pct - sz * 0.5).clamp(16.0, (dip_h - sz - 16.0).max(16.0));
                    ((dip_w - sz - 4.0).max(4.0), cy)
                }
            }
        };
        Self {
            ball: HudRect::new(x.round(), y.round(), (x + sz).round(), (y + sz).round()),
        }
    }

    /// Computes the nearest screen edge (`Top`, `Left`, or `Right`) and normalized coordinate along
    /// that edge when the user releases a Floating Ball drag.
    pub fn snap_for_center(
        cx: f32,
        cy: f32,
        dip_w: f32,
        dip_h: f32,
    ) -> (FloatingBallEdge, f32) {
        let safe_w = dip_w.max(1.0);
        let safe_h = dip_h.max(1.0);
        let dist_top = cy.max(0.0);
        let dist_left = cx.max(0.0);
        let dist_right = (safe_w - cx).max(0.0);
        if dist_top <= dist_left && dist_top <= dist_right && dist_top < 120.0 {
            (FloatingBallEdge::Top, (cx / safe_w).clamp(0.06, 0.94))
        } else if dist_left <= dist_right {
            (FloatingBallEdge::Left, (cy / safe_h).clamp(0.08, 0.92))
        } else {
            (FloatingBallEdge::Right, (cy / safe_h).clamp(0.08, 0.92))
        }
    }

    /// Returns `true` if `(dip_x, dip_y)` lies inside the edge reveal hot band for the snapped edge.
    pub fn is_in_reveal_zone(
        dip_x: f32,
        dip_y: f32,
        dip_w: f32,
        dip_h: f32,
        edge: FloatingBallEdge,
    ) -> bool {
        if dip_x < 0.0 || dip_y < 0.0 || dip_x > dip_w || dip_y > dip_h {
            return false;
        }
        // Always allow top edge reveal, plus the snapped edge's hot band.
        if dip_y <= HUD_TRIGGER_ZONE_DIP {
            return true;
        }
        match edge {
            FloatingBallEdge::Top => dip_y <= HUD_TRIGGER_ZONE_DIP,
            FloatingBallEdge::Left => dip_x <= HUD_TRIGGER_ZONE_DIP,
            FloatingBallEdge::Right => dip_x >= (dip_w - HUD_TRIGGER_ZONE_DIP),
        }
    }
}

/// Snapshot of runtime state rendered by the native Direct2D chrome + fullscreen floating ball
/// + popovers + optional bottom-right stats overlay.
#[derive(Debug, Clone)]
pub struct HudRenderState {
    pub device_name: String,
    pub rtt_ms: u32,
    pub fps: u32,
    pub target_fps: u32,
    pub video_width: u32,
    pub video_height: u32,
    pub bitrate_kbps: u32,
    pub rx_bitrate_kbps: u32,
    pub decode_ms_tenths: u32,
    pub queue_ms_tenths: u32,
    pub render_ms_tenths: u32,
    pub present_ms_tenths: u32,
    pub host_proc_ms_tenths: u32,
    pub controller_width: u32,
    pub controller_height: u32,
    pub host_native_width: u32,
    pub host_native_height: u32,
    pub resolution_mode: ResolutionMode,
    pub audio_enabled: bool,
    pub view_only: bool,
    pub virtual_display: bool,
    pub virtual_display_supported: bool,
    pub quality_mode: StreamQualityMode,
    pub custom_bitrate_enabled: bool,
    pub custom_bitrate_kbps: u32,
    pub codec: NativeVideoCodec,
    pub codec_preference: CodecPreference,
    pub color_mode: ColorMode,
    pub privacy_mode: PrivacyScreenMode,
    pub host_muted: bool,
    pub auto_lock_on_disconnect: bool,
    pub reconfiguring: bool,
    pub fullscreen: bool,
    pub maximized: bool,
    pub mouse_locked: bool,
    pub opacity: f32,
    pub hovered_button: Option<HudButton>,
    pub show_stats: bool,
    pub elapsed_secs: u64,
    pub menu_open: bool,
    pub hide_floating_ball_in_fullscreen: bool,
    pub floating_ball_edge: FloatingBallEdge,
    pub floating_ball_percent: f32,
    pub floating_ball_dragging: bool,
    pub floating_ball_drag_pos: Option<(f32, f32)>,
    pub active_popover: HudPopoverKind,
    pub vd_draft_mode: ResolutionMode,
    pub vd_draft_preset_idx: usize,
    pub vd_draft_fps_idx: usize,
}

impl HudRenderState {
    pub fn new(device_name: String, width: u32, height: u32, fps: u32, view_only: bool) -> Self {
        let safe_w = if width > 0 { width } else { 1920 };
        let safe_h = if height > 0 { height } else { 1080 };
        let safe_fps = if fps > 0 { fps } else { 60 };
        Self {
            device_name,
            rtt_ms: 0,
            fps: safe_fps,
            target_fps: safe_fps,
            video_width: safe_w,
            video_height: safe_h,
            bitrate_kbps: 35_000,
            rx_bitrate_kbps: 0,
            decode_ms_tenths: 0,
            queue_ms_tenths: 0,
            render_ms_tenths: 0,
            present_ms_tenths: 0,
            host_proc_ms_tenths: 0,
            controller_width: safe_w,
            controller_height: safe_h,
            host_native_width: safe_w,
            host_native_height: safe_h,
            resolution_mode: ResolutionMode::FollowController,
            audio_enabled: true,
            view_only,
            virtual_display: false,
            virtual_display_supported: true,
            quality_mode: StreamQualityMode::UltraHd,
            custom_bitrate_enabled: false,
            custom_bitrate_kbps: 35_000,
            codec: NativeVideoCodec::Hevc,
            codec_preference: CodecPreference::Auto,
            color_mode: ColorMode::Standard420,
            privacy_mode: PrivacyScreenMode::Off,
            host_muted: true,
            auto_lock_on_disconnect: false,
            reconfiguring: false,
            fullscreen: false,
            maximized: false,
            mouse_locked: false,
            opacity: 0.0,
            hovered_button: None,
            show_stats: false,
            elapsed_secs: 0,
            menu_open: false,
            hide_floating_ball_in_fullscreen: false,
            floating_ball_edge: FloatingBallEdge::Top,
            floating_ball_percent: 0.92,
            floating_ball_dragging: false,
            floating_ball_drag_pos: None,
            active_popover: HudPopoverKind::None,
            vd_draft_mode: ResolutionMode::FollowController,
            vd_draft_preset_idx: 4, // 1920x1080
            vd_draft_fps_idx: 1,    // 60 Hz
        }
    }

    pub fn apply_stream_state(&mut self, s: NativeStreamState) {
        if s.width > 0 {
            self.video_width = s.width;
        }
        if s.height > 0 {
            self.video_height = s.height;
        }
        if s.fps > 0 {
            self.target_fps = s.fps;
        }
        if s.bitrate_kbps > 0 {
            self.bitrate_kbps = s.bitrate_kbps;
        }
        if s.controller_width > 0 {
            self.controller_width = s.controller_width;
        }
        if s.controller_height > 0 {
            self.controller_height = s.controller_height;
        }
        if s.host_native_width > 0 {
            self.host_native_width = s.host_native_width;
        }
        if s.host_native_height > 0 {
            self.host_native_height = s.host_native_height;
        }
        self.resolution_mode = s.resolution_mode;
        self.virtual_display = s.virtual_display;
        self.virtual_display_supported = s.virtual_display_supported;
        self.quality_mode = s.quality_mode;
        self.custom_bitrate_enabled = s.custom_bitrate_enabled;
        if s.custom_bitrate_kbps > 0 {
            self.custom_bitrate_kbps = s.custom_bitrate_kbps;
        }
        self.codec = s.codec;
        self.codec_preference = s.codec_preference;
        self.color_mode = s.color_mode;
        self.privacy_mode = s.privacy_mode;
        self.host_muted = s.host_muted;
        self.auto_lock_on_disconnect = s.auto_lock_on_disconnect;
        self.reconfiguring = s.reconfiguring;
    }

    pub fn reset_vd_draft_from_live(&mut self) {
        self.vd_draft_mode = self.resolution_mode;
        self.vd_draft_preset_idx = WIN_RES_PRESETS
            .iter()
            .position(|&(w, h, _)| w == self.video_width && h == self.video_height)
            .unwrap_or(4);
        self.vd_draft_fps_idx = WIN_FPS_PRESETS
            .iter()
            .position(|&hz| hz == self.target_fps)
            .unwrap_or(1);
    }

    /// Returns `true` when the 40 DIP fused top bar is docked above the video viewport
    /// (windowed mode — in fullscreen the bar hides completely and switches to FloatingBall).
    #[inline]
    pub fn is_bar_docked(&self) -> bool {
        !self.fullscreen
    }

    /// Effective top-bar opacity: `1.0` in windowed mode, `0.0` in fullscreen (replaced by FloatingBall).
    #[inline]
    pub fn effective_bar_opacity(&self) -> f32 {
        if self.is_bar_docked() {
            1.0
        } else {
            0.0
        }
    }

    /// Effective fullscreen Floating Ball opacity: `0.0` in windowed mode; in fullscreen driven by
    /// `HudHoverController` (`self.opacity`), forced to `1.0` while menu is open or actively dragged.
    #[inline]
    pub fn effective_floating_ball_opacity(&self) -> f32 {
        if !self.fullscreen {
            return 0.0;
        }
        if self.menu_open || self.floating_ball_dragging {
            return 1.0;
        }
        if self.hide_floating_ball_in_fullscreen {
            return 0.0;
        }
        self.opacity.clamp(0.0, 1.0)
    }

    /// Returns `true` if the 40 DIP fused top bar is rendered and interactive.
    #[inline]
    pub fn is_bar_visible(&self) -> bool {
        self.effective_bar_opacity() > 0.001
    }

    /// Returns `true` if the fullscreen Floating Ball is rendered and interactive.
    #[inline]
    pub fn is_floating_ball_visible(&self) -> bool {
        self.effective_floating_ball_opacity() > 0.001
    }

    /// Returns `true` if any Direct2D chrome (top bar, floating ball, popover, or stats card)
    /// requires drawing. In fullscreen with tucked ball and `show_stats == false`, returns `false`
    /// so Direct2D `BeginDraw` is completely skipped!
    #[inline]
    pub fn has_visible_overlay(&self) -> bool {
        self.is_bar_visible()
            || self.is_floating_ball_visible()
            || self.show_stats
            || (!self.fullscreen && self.active_popover != HudPopoverKind::None)
    }

    /// Vertical pixel offset reserved for the docked 40 DIP top bar above the D3D11 video viewport.
    /// Returns `0` in fullscreen so video fills 100% of the display.
    #[inline]
    pub fn video_top_offset_px(&self, client_h_px: u32, dpi: f32) -> u32 {
        if self.is_bar_docked() {
            compute_top_bar_offset_px(client_h_px, dpi)
        } else {
            0
        }
    }

    /// Compact single-line telemetry summary string (preserves shortcut contract assertions).
    pub fn telemetry_text(&self) -> String {
        let rtt = if self.rtt_ms == 0 {
            "--ms".to_string()
        } else {
            format!("{}ms", self.rtt_ms)
        };
        if self.mouse_locked {
            format!(
                "{} · {} FPS · {}×{} · {}",
                rtt,
                self.fps,
                self.video_width,
                self.video_height,
                mouse_lock_shortcut_badge(),
            )
        } else {
            format!(
                "{} · {} FPS · {}×{}",
                rtt, self.fps, self.video_width, self.video_height
            )
        }
    }

    /// Compact readout displayed next to the 3-bar signal indicator inside the 40 DIP bar.
    pub fn bar_status_text(&self) -> String {
        let elapsed = format_elapsed_duration(self.elapsed_secs);
        if self.mouse_locked {
            format!("{elapsed} · {}", mouse_lock_shortcut_badge())
        } else if self.view_only {
            format!("{elapsed} · 仅观看")
        } else {
            elapsed
        }
    }

    /// Label inside the Chrome/UU-style white active Display Tab.
    pub fn display_tab_label(&self) -> String {
        let res = if self.reconfiguring {
            "切换中…".to_string()
        } else if self.video_width > 0 && self.video_height > 0 {
            format!("{}×{}", self.video_width, self.video_height)
        } else {
            "自适应".to_string()
        };
        if self.virtual_display {
            format!("虚拟屏 ({res})")
        } else {
            format!("显示屏 1 ({res})")
        }
    }

    /// Vertical UU `StatisticsBall` readout lines rendered in the bottom-right translucent card.
    pub fn stats_overlay_lines(&self) -> Vec<String> {
        let rtt = if self.rtt_ms == 0 {
            "-- ms".to_string()
        } else {
            format!("{} ms", self.rtt_ms)
        };
        let mut lines = vec![
            format_elapsed_duration(self.elapsed_secs),
            "D3D11".to_string(),
            format!("{} fps", self.fps),
            rtt,
            format_resolution_badge(self.video_width, self.video_height),
        ];
        if self.rx_bitrate_kbps > 0 {
            lines.push(format!("{:.1} Mbps", self.rx_bitrate_kbps as f32 / 1000.0));
        }
        if self.decode_ms_tenths > 0 || self.render_ms_tenths > 0 || self.host_proc_ms_tenths > 0 {
            lines.push(format!(
                "h{:.1} d{:.1} q{:.1} r{:.1}",
                self.host_proc_ms_tenths as f32 / 10.0,
                self.decode_ms_tenths as f32 / 10.0,
                self.queue_ms_tenths as f32 / 10.0,
                (self.render_ms_tenths + self.present_ms_tenths) as f32 / 10.0,
            ));
        }
        if self.mouse_locked {
            lines.push(mouse_lock_shortcut_badge());
        }
        lines
    }
}

/// Pure DIP geometry of the 40 DIP fused top bar and all interactive buttons (shared between
/// Direct2D rendering, `WM_NCHITTEST` `HTCAPTION`, and `WM_LBUTTONDOWN` hit-testing).
#[derive(Debug, Clone, Copy)]
pub struct HudLayout {
    /// Full 40 DIP fused top bar bounds `(0, 0, dip_width, 40)`.
    pub capsule: HudRect,
    /// Blue LinkPulse mini badge on the far left.
    pub badge_rect: HudRect,
    /// Device name text rect beside the mini badge.
    pub device_name_rect: HudRect,
    /// Security Shield button opening the Security Status popover.
    pub shield_btn: HudRect,
    /// Active white bottom-docked display tab (`显示屏 1 (W×H)` / `虚拟屏 (W×H)`).
    pub display_tab_rect: HudRect,
    /// `+` Virtual Display quick-toggle button right of the display tab.
    pub plus_btn: HudRect,
    /// 3-bar signal strength icon rect.
    pub signal_rect: HudRect,
    /// Elapsed time (and mouse-lock shortcut badge when locked) rect.
    pub telemetry_rect: HudRect,
    /// Combined clickable pill wrapping signal bars + elapsed timer (`HudButton::StatsPopover`).
    pub connect_state_btn: HudRect,
    /// Active mouse-lock unlock pill (visible when `mouse_locked == true`).
    pub mouse_lock_btn: HudRect,
    /// Audio quick-toggle icon button.
    pub audio_btn: HudRect,
    /// `控制中心` button opening the native Win32 cascading menu.
    pub control_center_btn: HudRect,
    /// Hairline vertical divider between `控制中心` and Windows native caption buttons.
    pub separator_x: f32,
    /// Windows Minimize (`—`) caption button.
    pub win_minimize_btn: HudRect,
    /// Windows Maximize / Restore (`☐` / `❐`) caption button.
    pub win_maximize_btn: HudRect,
    /// Windows Close (`✕`, red hover `#C42B1C`) caption button.
    pub win_close_btn: HudRect,
}

impl HudLayout {
    /// Computes the 40 DIP fused top bar layout in DIPs for a viewport of width `dip_width`.
    pub fn compute(dip_width: f32, mouse_locked: bool) -> Self {
        Self::compute_for_mode(dip_width, mouse_locked, false)
    }

    /// Computes the 40 DIP fused top bar layout in DIPs for either windowed or fullscreen mode.
    pub fn compute_for_mode(dip_width: f32, mouse_locked: bool, _fullscreen: bool) -> Self {
        const BAR_H: f32 = UU_TOP_BAR_HEIGHT_DIP;
        const PAD_X: f32 = 10.0;
        const BTN_H: f32 = 28.0;
        const BTN_TOP: f32 = (BAR_H - BTN_H) * 0.5;
        const BTN_BOTTOM: f32 = BTN_TOP + BTN_H;
        const BTN_GAP: f32 = 5.0;
        const CAP_W: f32 = WIN_CAPTION_BUTTON_WIDTH_DIP;

        let safe_w = dip_width.max(420.0);
        let capsule = HudRect::new(0.0, 0.0, safe_w, BAR_H);

        // Far-right Windows native caption buttons (full 40 DIP height, flush to right edge).
        let win_close_btn = HudRect::new(safe_w - CAP_W, 0.0, safe_w, BAR_H - 1.0);
        let win_maximize_btn =
            HudRect::new(win_close_btn.left - CAP_W, 0.0, win_close_btn.left, BAR_H - 1.0);
        let win_minimize_btn = HudRect::new(
            win_maximize_btn.left - CAP_W,
            0.0,
            win_maximize_btn.left,
            BAR_H - 1.0,
        );

        let separator_x = win_minimize_btn.left - 8.0;

        // Right tool cluster left of the caption divider: `[解锁鼠标] [声音] [控制中心] | — ☐ ✕`.
        let control_center_w = 90.0;
        let audio_w = 30.0;
        let mouse_lock_w = 72.0;

        let cc_right = separator_x - 8.0;
        let control_center_btn =
            HudRect::new(cc_right - control_center_w, BTN_TOP, cc_right, BTN_BOTTOM);

        let audio_right = control_center_btn.left - BTN_GAP;
        let audio_btn = HudRect::new(audio_right - audio_w, BTN_TOP, audio_right, BTN_BOTTOM);

        let (mouse_lock_btn, right_cluster_left) = if mouse_locked {
            let ml_right = audio_btn.left - BTN_GAP;
            let ml = HudRect::new(ml_right - mouse_lock_w, BTN_TOP, ml_right, BTN_BOTTOM);
            (ml, ml.left)
        } else {
            (HudRect::empty(), audio_btn.left)
        };

        // Left cluster (1:1 macOS/UU order):
        // `[LP] [DeviceName] [Shield] [显示屏 1 (W×H)] [+] [Signal + HH:MM:SS]`
        let badge_rect = HudRect::new(PAD_X, 11.0, PAD_X + 18.0, 29.0);
        let name_left = badge_rect.right + 7.0;

        let shield_w = 26.0;
        let tab_w = 152.0;
        let plus_w = 28.0;
        let signal_w = 15.0;
        let desired_tel_w = if mouse_locked { 236.0 } else { 80.0 };

        // Shrink device name first on narrower windows so controls never collide.
        let fixed_after_name = 4.0 + shield_w + 4.0 + tab_w + 4.0 + plus_w + 6.0 + 8.0 + signal_w + 6.0 + desired_tel_w + 10.0;
        let max_name_w = (right_cluster_left - name_left - fixed_after_name).clamp(0.0, 124.0);
        let device_name_rect = if max_name_w >= 26.0 {
            HudRect::new(name_left, 0.0, name_left + max_name_w, BAR_H)
        } else {
            HudRect::empty()
        };

        let shield_left = if device_name_rect.is_empty() {
            name_left + 2.0
        } else {
            device_name_rect.right + 4.0
        };
        let shield_btn = if shield_left + shield_w <= right_cluster_left - 8.0 {
            HudRect::new(shield_left, 7.0, shield_left + shield_w, 33.0)
        } else {
            HudRect::empty()
        };

        let tab_left = if shield_btn.is_empty() {
            shield_left
        } else {
            shield_btn.right + 5.0
        };
        let tab_avail = (right_cluster_left - tab_left - 8.0).max(0.0);
        let actual_tab_w = tab_w.min(tab_avail);
        let display_tab_rect = if actual_tab_w >= 68.0 {
            // Bottom-docked Chrome/UU white active tab (`height = 33 DIP`, flush to bottom edge).
            HudRect::new(tab_left, BAR_H - 33.0, tab_left + actual_tab_w, BAR_H)
        } else {
            HudRect::empty()
        };

        let plus_left = if display_tab_rect.is_empty() {
            tab_left
        } else {
            display_tab_rect.right + 4.0
        };
        let plus_btn = if plus_left + plus_w <= right_cluster_left - 8.0 {
            HudRect::new(plus_left, BTN_TOP, plus_left + plus_w, BTN_BOTTOM)
        } else {
            HudRect::empty()
        };

        let conn_left = if plus_btn.is_empty() {
            plus_left
        } else {
            plus_btn.right + 4.0
        };
        let sig_left = conn_left + 7.0;
        let signal_rect = if sig_left + signal_w <= right_cluster_left - 8.0 {
            HudRect::new(sig_left, 12.0, sig_left + signal_w, 28.0)
        } else {
            HudRect::empty()
        };

        let tel_left = if signal_rect.is_empty() {
            sig_left
        } else {
            signal_rect.right + 6.0
        };
        let tel_right = (tel_left + desired_tel_w).min((right_cluster_left - 12.0).max(tel_left));
        let telemetry_rect = HudRect::new(tel_left, 0.0, tel_right, BAR_H);

        let connect_state_btn = if !signal_rect.is_empty() && telemetry_rect.right > conn_left + 16.0
        {
            HudRect::new(
                conn_left,
                BTN_TOP,
                (telemetry_rect.right + 7.0).min(right_cluster_left - 6.0),
                BTN_BOTTOM,
            )
        } else {
            HudRect::empty()
        };

        Self {
            capsule,
            badge_rect,
            device_name_rect,
            shield_btn,
            display_tab_rect,
            plus_btn,
            signal_rect,
            telemetry_rect,
            connect_state_btn,
            mouse_lock_btn,
            audio_btn,
            control_center_btn,
            separator_x,
            win_minimize_btn,
            win_maximize_btn,
            win_close_btn,
        }
    }

    /// Hit-tests a pointer coordinate `(dip_x, dip_y)` against interactive top-bar buttons.
    /// Returns `None` on blank draggable titlebar space (which `WM_NCHITTEST` turns into `HTCAPTION`).
    pub fn hit_test_button(&self, dip_x: f32, dip_y: f32) -> Option<HudButton> {
        if self.win_close_btn.contains(dip_x, dip_y) {
            Some(HudButton::WindowClose)
        } else if self.win_maximize_btn.contains(dip_x, dip_y) {
            Some(HudButton::WindowMaximize)
        } else if self.win_minimize_btn.contains(dip_x, dip_y) {
            Some(HudButton::WindowMinimize)
        } else if self.control_center_btn.contains(dip_x, dip_y) {
            Some(HudButton::ControlCenter)
        } else if self.audio_btn.contains(dip_x, dip_y) {
            Some(HudButton::AudioToggle)
        } else if self.mouse_lock_btn.contains(dip_x, dip_y) {
            Some(HudButton::MouseLockToggle)
        } else if self.shield_btn.contains(dip_x, dip_y) {
            Some(HudButton::SecurityShield)
        } else if self.display_tab_rect.contains(dip_x, dip_y) {
            Some(HudButton::DisplayTab)
        } else if self.plus_btn.contains(dip_x, dip_y) {
            Some(HudButton::VirtualDisplayToggle)
        } else if self.connect_state_btn.contains(dip_x, dip_y) {
            Some(HudButton::StatsPopover)
        } else {
            None
        }
    }

    /// Returns `true` if `(dip_x, dip_y)` lies inside the 40 DIP fused bar (excludes `dip_y >= 40.0`
    /// so row 0 of the video surface right below never overlaps the bar).
    pub fn contains_capsule(&self, dip_x: f32, dip_y: f32) -> bool {
        self.capsule.contains(dip_x, dip_y)
    }
}

/// Pure DIP geometry of the active in-window popover card (`Security`, `VirtualDisplay`, or `Stats`),
/// shared between Direct2D painting and Win32 pointer hit-testing.
#[derive(Debug, Clone, Copy)]
pub struct PopoverLayout {
    pub card: HudRect,
    pub primary_row: HudRect,
    pub secondary_row: HudRect,
    pub tertiary_row: HudRect,
    pub action_btn: HudRect,
    pub secondary_btn: HudRect,
}

impl PopoverLayout {
    pub fn compute(kind: HudPopoverKind, bar: &HudLayout, dip_w: f32) -> Option<Self> {
        match kind {
            HudPopoverKind::None => None,
            HudPopoverKind::Security => {
                let card_w = 292.0;
                let card_h = 204.0;
                let left = (bar.shield_btn.left - 34.0)
                    .clamp(12.0, (dip_w - card_w - 12.0).max(12.0));
                let top = UU_TOP_BAR_HEIGHT_DIP + 6.0;
                let card = HudRect::new(left, top, left + card_w, top + card_h);
                let primary_row =
                    HudRect::new(left + 12.0, top + 52.0, left + card_w - 12.0, top + 96.0);
                let secondary_row =
                    HudRect::new(left + 12.0, top + 104.0, left + card_w - 12.0, top + 144.0);
                let tertiary_row =
                    HudRect::new(left + 12.0, top + 152.0, left + card_w - 12.0, top + 192.0);
                Some(Self {
                    card,
                    primary_row,
                    secondary_row,
                    tertiary_row,
                    action_btn: HudRect::empty(),
                    secondary_btn: HudRect::empty(),
                })
            }
            HudPopoverKind::VirtualDisplay => {
                let card_w = 312.0;
                let card_h = 228.0;
                let anchor = if bar.plus_btn.is_empty() {
                    200.0
                } else {
                    bar.plus_btn.left - 32.0
                };
                let left = anchor.clamp(12.0, (dip_w - card_w - 12.0).max(12.0));
                let top = UU_TOP_BAR_HEIGHT_DIP + 6.0;
                let card = HudRect::new(left, top, left + card_w, top + card_h);
                let primary_row =
                    HudRect::new(left + 14.0, top + 52.0, left + card_w - 14.0, top + 84.0);
                let secondary_row =
                    HudRect::new(left + 14.0, top + 90.0, left + card_w - 14.0, top + 122.0);
                let tertiary_row =
                    HudRect::new(left + 14.0, top + 128.0, left + card_w - 14.0, top + 160.0);
                let secondary_btn =
                    HudRect::new(left + 16.0, top + 182.0, left + 114.0, top + 212.0);
                let action_btn = HudRect::new(
                    left + card_w - 154.0,
                    top + 182.0,
                    left + card_w - 16.0,
                    top + 212.0,
                );
                Some(Self {
                    card,
                    primary_row,
                    secondary_row,
                    tertiary_row,
                    action_btn,
                    secondary_btn,
                })
            }
            HudPopoverKind::Stats => {
                let card_w = 290.0;
                let card_h = 286.0;
                let anchor_x = if bar.connect_state_btn.is_empty() {
                    240.0
                } else {
                    bar.connect_state_btn.left - 28.0
                };
                let left = anchor_x.clamp(12.0, (dip_w - card_w - 12.0).max(12.0));
                let top = UU_TOP_BAR_HEIGHT_DIP + 6.0;
                let card = HudRect::new(left, top, left + card_w, top + card_h);
                let action_btn = HudRect::new(
                    left + 16.0,
                    top + card_h - 42.0,
                    left + card_w - 16.0,
                    top + card_h - 14.0,
                );
                Some(Self {
                    card,
                    primary_row: HudRect::empty(),
                    secondary_row: HudRect::empty(),
                    tertiary_row: HudRect::empty(),
                    action_btn,
                    secondary_btn: HudRect::empty(),
                })
            }
        }
    }

    pub fn hit_test_button(
        &self,
        kind: HudPopoverKind,
        dip_x: f32,
        dip_y: f32,
    ) -> Option<HudButton> {
        match kind {
            HudPopoverKind::None => None,
            HudPopoverKind::Security => {
                if self.primary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverCyclePrivacyMode)
                } else if self.secondary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverToggleHostMuted)
                } else if self.tertiary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverToggleAutoLock)
                } else {
                    None
                }
            }
            HudPopoverKind::VirtualDisplay => {
                if self.primary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverVdCycleResMode)
                } else if self.secondary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverVdCycleCustomRes)
                } else if self.tertiary_row.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverVdCycleFps)
                } else if self.action_btn.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverVdApply)
                } else if self.secondary_btn.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverVdSwitchPhysical)
                } else {
                    None
                }
            }
            HudPopoverKind::Stats => {
                if self.action_btn.contains(dip_x, dip_y) {
                    Some(HudButton::PopoverToggleStatsOverlay)
                } else {
                    None
                }
            }
        }
    }
}

/// Pure DIP geometry for the bottom-right `StatisticsBall` network stats overlay.
#[derive(Debug, Clone, Copy)]
pub struct StatsOverlayLayout {
    pub card: HudRect,
    pub pad_x: f32,
    pub pad_y: f32,
    pub line_height: f32,
}

impl StatsOverlayLayout {
    pub fn compute(dip_width: f32, dip_height: f32, mouse_locked: bool, line_count: usize) -> Self {
        Self::compute_with_min_width(
            dip_width,
            dip_height,
            line_count,
            if mouse_locked { 194.0 } else { 98.0 },
        )
    }

    pub fn compute_for_lines(
        dip_width: f32,
        dip_height: f32,
        mouse_locked: bool,
        lines: &[String],
    ) -> Self {
        const PAD_X: f32 = 10.0;
        const CHAR_W_DIP: f32 = 6.8;
        let max_chars = lines.iter().map(|s| s.chars().count()).max().unwrap_or(0);
        let text_needed_w = (max_chars as f32) * CHAR_W_DIP + PAD_X * 2.0 + 8.0;
        let base_w: f32 = if mouse_locked { 194.0 } else { 98.0 };
        Self::compute_with_min_width(dip_width, dip_height, lines.len(), base_w.max(text_needed_w))
    }

    fn compute_with_min_width(
        dip_width: f32,
        dip_height: f32,
        line_count: usize,
        card_w: f32,
    ) -> Self {
        const PAD_X: f32 = 10.0;
        const PAD_Y: f32 = 7.0;
        const LINE_H: f32 = 15.5;

        let card_h = PAD_Y * 2.0 + (line_count.max(1) as f32) * LINE_H;

        let right = (dip_width - STATS_OVERLAY_MARGIN_DIP).max(card_w + 4.0);
        let left = (right - card_w).max(4.0);
        let bottom =
            (dip_height - STATS_OVERLAY_MARGIN_DIP).max(UU_TOP_BAR_HEIGHT_DIP + card_h + 4.0);
        let top = (bottom - card_h).max(UU_TOP_BAR_HEIGHT_DIP + 4.0);

        Self {
            card: HudRect::new(left, top, right, bottom),
            pad_x: PAD_X,
            pad_y: PAD_Y,
            line_height: LINE_H,
        }
    }
}

/// Manages fullscreen Floating Ball edge reveal, dwell delay, and smooth opacity fade
/// (ensuring zero Direct2D draw cost once tucked away in fullscreen).
#[derive(Debug, Clone)]
pub struct HudHoverController {
    expanded: bool,
    pointer_inside_zone: bool,
    dwell_remaining_secs: f32,
    opacity: f32,
}

impl Default for HudHoverController {
    fn default() -> Self {
        Self::new()
    }
}

impl HudHoverController {
    pub fn new() -> Self {
        Self {
            expanded: false,
            pointer_inside_zone: false,
            dwell_remaining_secs: 0.0,
            opacity: 0.0,
        }
    }

    /// Forces the fullscreen floating ball briefly visible (e.g., on fullscreen entry or escape chord).
    pub fn nudge_reveal(&mut self, dwell_secs: f32) {
        self.expanded = true;
        self.dwell_remaining_secs = self.dwell_remaining_secs.max(dwell_secs);
    }

    /// Resets hover animation state to collapsed (e.g. when returning to windowed mode).
    pub fn reset_collapsed(&mut self) {
        self.expanded = false;
        self.pointer_inside_zone = false;
        self.dwell_remaining_secs = 0.0;
        self.opacity = 0.0;
    }

    /// Updates top-edge hover state from a client pointer coordinate in DIPs.
    pub fn on_pointer_move(
        &mut self,
        dip_x: f32,
        dip_y: f32,
        dip_width: f32,
        mouse_locked: bool,
    ) -> bool {
        if mouse_locked {
            self.pointer_inside_zone = false;
            return false;
        }

        let in_x = dip_x >= 0.0 && dip_x <= dip_width.max(1.0);
        let in_keep_open_band = in_x && dip_y >= 0.0 && dip_y <= HUD_KEEP_OPEN_ZONE_DIP;

        let was_expanded = self.expanded;
        if self.expanded {
            if in_keep_open_band {
                self.pointer_inside_zone = true;
                self.dwell_remaining_secs = 0.45;
            } else {
                self.pointer_inside_zone = false;
            }
        } else if in_x && dip_y >= 0.0 && dip_y <= HUD_TRIGGER_ZONE_DIP {
            self.expanded = true;
            self.pointer_inside_zone = true;
            self.dwell_remaining_secs = 0.45;
        }

        was_expanded != self.expanded
    }

    /// Edge-aware fullscreen Floating Ball reveal: wakes when cursor enters the top or snapped
    /// edge hot band, and keeps the ball visible while hovering the ball itself.
    #[allow(clippy::too_many_arguments)]
    pub fn on_fullscreen_pointer_move(
        &mut self,
        dip_x: f32,
        dip_y: f32,
        dip_width: f32,
        dip_height: f32,
        edge: FloatingBallEdge,
        edge_percent: f32,
        mouse_locked: bool,
        hide_ball: bool,
    ) -> bool {
        if mouse_locked || hide_ball {
            self.pointer_inside_zone = false;
            return false;
        }

        let ball = FloatingBallLayout::compute(dip_width, dip_height, edge, edge_percent, None).ball;
        let over_ball = ball.contains(dip_x, dip_y);
        let in_edge = FloatingBallLayout::is_in_reveal_zone(dip_x, dip_y, dip_width, dip_height, edge);

        let was_expanded = self.expanded;
        if self.expanded {
            if over_ball || in_edge {
                self.pointer_inside_zone = true;
                self.dwell_remaining_secs = 1.6;
            } else {
                self.pointer_inside_zone = false;
            }
        } else if in_edge {
            self.expanded = true;
            self.pointer_inside_zone = true;
            self.dwell_remaining_secs = 1.8;
        }

        was_expanded != self.expanded
    }

    /// Called when the pointer leaves the window client area.
    pub fn on_pointer_leave(&mut self) {
        self.pointer_inside_zone = false;
    }

    /// Advances smooth fade-in / fade-out by `dt_secs`. Returns `true` if opacity changed.
    pub fn step(&mut self, dt_secs: f32) -> bool {
        let prev = self.opacity;
        if self.expanded && !self.pointer_inside_zone {
            self.dwell_remaining_secs = (self.dwell_remaining_secs - dt_secs).max(0.0);
            if self.dwell_remaining_secs <= 0.0 {
                self.expanded = false;
            }
        }

        let target = if self.expanded { 1.0 } else { 0.0 };
        let speed = if target > self.opacity { 8.5 } else { 5.5 };
        if self.opacity < target {
            self.opacity = (self.opacity + dt_secs * speed).min(target);
        } else if self.opacity > target {
            self.opacity = (self.opacity - dt_secs * speed).max(target);
        }

        (self.opacity - prev).abs() > 1e-4
    }

    #[inline]
    pub fn opacity(&self) -> f32 {
        self.opacity
    }

    #[inline]
    pub fn is_visible(&self) -> bool {
        self.opacity > 0.001
    }

    #[inline]
    pub fn needs_timer(&self) -> bool {
        self.expanded || self.opacity > 0.001
    }
}

/// Direct2D 1.1 + DirectWrite renderer bound directly to the D3D11 SwapChain backbuffer.
pub(crate) struct HudD2d {
    _d2d_factory: ID2D1Factory1,
    _d2d_device: ID2D1Device,
    dc: ID2D1DeviceContext,
    _dwrite_factory: IDWriteFactory,
    badge_format: IDWriteTextFormat,
    title_format: IDWriteTextFormat,
    tab_format: IDWriteTextFormat,
    button_format: IDWriteTextFormat,
    symbol_format: IDWriteTextFormat,
    mono_format: IDWriteTextFormat,
    card_title_format: IDWriteTextFormat,
    card_sub_format: IDWriteTextFormat,
    card_value_format: IDWriteTextFormat,
    brush: ID2D1SolidColorBrush,
    target_bitmap: Option<ID2D1Bitmap1>,
    /// Reusable UTF-16 encoding scratch buffer so `draw_text_clip` performs zero per-frame heap allocs.
    utf16_scratch: RefCell<Vec<u16>>,
}

impl HudD2d {
    pub(crate) fn new(dxgi_device: &IDXGIDevice) -> Result<Self, NativePlayerError> {
        unsafe {
            let d2d_factory: ID2D1Factory1 =
                D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None).map_err(|e| {
                    NativePlayerError::InitFailed(format!("D2D1CreateFactory failed: {e}"))
                })?;

            let d2d_device = d2d_factory.CreateDevice(dxgi_device).map_err(|e| {
                NativePlayerError::InitFailed(format!("ID2D1Factory1::CreateDevice failed: {e}"))
            })?;

            let dc = d2d_device
                .CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE)
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!(
                        "ID2D1Device::CreateDeviceContext failed: {e}"
                    ))
                })?;

            dc.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            dc.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

            let dwrite_factory: IDWriteFactory =
                DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED).map_err(|e| {
                    NativePlayerError::InitFailed(format!("DWriteCreateFactory failed: {e}"))
                })?;

            let badge_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                9.5,
                DWRITE_FONT_WEIGHT_BOLD,
                DWRITE_TEXT_ALIGNMENT_CENTER,
            )?;
            let title_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                12.5,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let tab_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                12.0,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let button_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                12.0,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_CENTER,
            )?;
            let symbol_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                15.0,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_TEXT_ALIGNMENT_CENTER,
            )?;
            let mono_format = create_text_format(
                &dwrite_factory,
                w!("Consolas"),
                11.5,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let card_title_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                13.5,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let card_sub_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                11.0,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let card_value_format = create_text_format(
                &dwrite_factory,
                w!("Consolas"),
                11.5,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_TRAILING,
            )?;

            let init_color = rgba(1.0, 1.0, 1.0, 1.0);
            let brush = dc.CreateSolidColorBrush(&init_color, None).map_err(|e| {
                NativePlayerError::InitFailed(format!("CreateSolidColorBrush failed: {e}"))
            })?;

            Ok(Self {
                _d2d_factory: d2d_factory,
                _d2d_device: d2d_device,
                dc,
                _dwrite_factory: dwrite_factory,
                badge_format,
                title_format,
                tab_format,
                button_format,
                symbol_format,
                mono_format,
                card_title_format,
                card_sub_format,
                card_value_format,
                brush,
                target_bitmap: None,
                utf16_scratch: RefCell::new(Vec::with_capacity(128)),
            })
        }
    }

    /// Binds Direct2D onto the SwapChain's backbuffer 0 (`IDXGISurface`) so HUD rendering
    /// happens inside the same SwapChain present without breaking DirectFlip.
    pub(crate) fn attach_backbuffer(
        &mut self,
        swap_chain: &IDXGISwapChain1,
        dpi: f32,
    ) -> Result<(), NativePlayerError> {
        let safe_dpi = dpi.max(96.0);
        unsafe {
            self.release_target();
            let surface: IDXGISurface = swap_chain.GetBuffer(0).map_err(|e| {
                NativePlayerError::InitFailed(format!(
                    "SwapChain::GetBuffer(IDXGISurface) failed: {e}"
                ))
            })?;

            let props = D2D1_BITMAP_PROPERTIES1 {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: safe_dpi,
                dpiY: safe_dpi,
                bitmapOptions: D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
                colorContext: ManuallyDrop::new(None),
            };

            let bitmap = self
                .dc
                .CreateBitmapFromDxgiSurface(&surface, Some(&props))
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!(
                        "CreateBitmapFromDxgiSurface failed: {e}"
                    ))
                })?;

            self.dc.SetTarget(&bitmap);
            self.dc.SetDpi(safe_dpi, safe_dpi);
            self.target_bitmap = Some(bitmap);
            Ok(())
        }
    }

    /// Releases references to the SwapChain backbuffer (must be called before `ResizeBuffers`).
    pub(crate) fn release_target(&mut self) {
        unsafe {
            self.dc.SetTarget(None::<&ID2D1Image>);
        }
        self.target_bitmap = None;
    }

    /// Draws the active native chrome (windowed 40 DIP fused bar + optional popover, OR fullscreen
    /// `44×44` Floating Ball) and/or bottom-right `StatisticsBall` overlay directly onto the
    /// SwapChain backbuffer. Skips `BeginDraw` completely when nothing is visible.
    pub(crate) fn draw(
        &self,
        state: &HudRenderState,
        client_w_px: u32,
        client_h_px: u32,
        dpi: f32,
    ) {
        if !state.has_visible_overlay()
            || self.target_bitmap.is_none()
            || client_w_px == 0
            || client_h_px == 0
        {
            return;
        }

        let safe_dpi = dpi.max(96.0);
        let scale = 96.0 / safe_dpi;
        let dip_w = client_w_px as f32 * scale;
        let dip_h = client_h_px as f32 * scale;
        let bar_bottom_dip = if state.is_bar_docked() {
            docked_bar_bottom_dip(state, client_h_px, safe_dpi)
        } else {
            UU_TOP_BAR_HEIGHT_DIP
        };

        let bar_alpha = state.effective_bar_opacity();
        let ball_alpha = state.effective_floating_ball_opacity();

        unsafe {
            self.dc.SetDpi(safe_dpi, safe_dpi);
            self.dc.BeginDraw();

            if bar_alpha > 0.001 && bar_bottom_dip > 0.0 {
                let layout = HudLayout::compute(dip_w, state.mouse_locked);
                self.draw_top_bar(state, &layout, dip_w, bar_bottom_dip, safe_dpi, bar_alpha);
                if state.active_popover != HudPopoverKind::None {
                    if let Some(pop) = PopoverLayout::compute(state.active_popover, &layout, dip_w)
                    {
                        self.draw_popover(state, &pop);
                    }
                }
            }

            if ball_alpha > 0.001 {
                let fb = FloatingBallLayout::compute(
                    dip_w,
                    dip_h,
                    state.floating_ball_edge,
                    state.floating_ball_percent,
                    state.floating_ball_drag_pos,
                );
                self.draw_floating_ball(state, fb.ball, ball_alpha);
            }

            if state.show_stats {
                self.draw_stats_overlay(state, dip_w, dip_h);
            }

            let _ = self.dc.EndDraw(None, None);
        }
    }

    unsafe fn draw_top_bar(
        &self,
        state: &HudRenderState,
        layout: &HudLayout,
        dip_w: f32,
        bar_bottom_dip: f32,
        dpi: f32,
        alpha: f32,
    ) {
        let hairline_h = top_bar_hairline_height_dip(dpi);
        let hairline_top = (bar_bottom_dip - hairline_h).max(0.0);

        // 1. 40 DIP Apple/UU fused bar background (#ECEEF2) + bottom 1px hairline (#DCDFE6)
        //    aligned cleanly to the exact physical video viewport boundary at any DPI.
        self.set_color(rgb_hex(0xEC, 0xEE, 0xF2, alpha));
        let bar_d2d = D2D_RECT_F {
            left: 0.0,
            top: 0.0,
            right: dip_w,
            bottom: bar_bottom_dip,
        };
        self.dc.FillRectangle(&bar_d2d, &self.brush);

        self.set_color(rgb_hex(0xDC, 0xDF, 0xE6, alpha));
        let hairline = D2D_RECT_F {
            left: 0.0,
            top: hairline_top,
            right: dip_w,
            bottom: bar_bottom_dip,
        };
        self.dc.FillRectangle(&hairline, &self.brush);

        // A short client can leave less room than the fixed-size buttons and text need.
        if bar_bottom_dip < UU_TOP_BAR_HEIGHT_DIP {
            let content = D2D_RECT_F {
                bottom: hairline_top,
                ..bar_d2d
            };
            self.dc
                .PushAxisAlignedClip(&content, D2D1_ANTIALIAS_MODE_ALIASED);
        }

        // 2. LinkPulse mini blue badge (#0066CC, radius 4.5, white "LP").
        let badge_rr = D2D1_ROUNDED_RECT {
            rect: layout.badge_rect.to_d2d(),
            radiusX: 4.5,
            radiusY: 4.5,
        };
        self.set_color(rgb_hex(0x00, 0x66, 0xCC, alpha));
        self.dc.FillRoundedRectangle(&badge_rr, &self.brush);
        self.draw_text_clip(
            "LP",
            &self.badge_format,
            layout.badge_rect.to_d2d(),
            rgba(1.0, 1.0, 1.0, 0.98 * alpha),
        );

        // 3. Device name (#1D1D1F).
        if !layout.device_name_rect.is_empty() {
            let name = if state.device_name.is_empty() {
                "瞬连 LinkPulse"
            } else {
                state.device_name.as_str()
            };
            self.draw_text_clip(
                name,
                &self.title_format,
                layout.device_name_rect.to_d2d(),
                rgb_hex(0x1D, 0x1D, 0x1F, alpha),
            );
        }

        // 4. Security Shield button (`WindowTabPrivacySecurityCell`).
        if !layout.shield_btn.is_empty() {
            let active = state.active_popover == HudPopoverKind::Security;
            let hovered = state.hovered_button == Some(HudButton::SecurityShield);
            if active || hovered {
                let rr = D2D1_ROUNDED_RECT {
                    rect: layout.shield_btn.to_d2d(),
                    radiusX: 7.0,
                    radiusY: 7.0,
                };
                self.set_color(if active {
                    rgb_hex(0xD4, 0xD9, 0xE4, alpha)
                } else {
                    rgb_hex(0xE0, 0xE3, 0xEB, alpha)
                });
                self.dc.FillRoundedRectangle(&rr, &self.brush);
            }
            let shield_color = if state.privacy_mode != PrivacyScreenMode::Off {
                rgb_hex(0x16, 0xA3, 0x4A, alpha)
            } else {
                rgb_hex(0xD9, 0x77, 0x06, alpha)
            };
            let cx = (layout.shield_btn.left + layout.shield_btn.right) * 0.5;
            let cy = (layout.shield_btn.top + layout.shield_btn.bottom) * 0.5;
            let shield_outer = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: cx - 5.5,
                    top: cy - 6.5,
                    right: cx + 5.5,
                    bottom: cy + 6.0,
                },
                radiusX: 3.2,
                radiusY: 4.5,
            };
            self.set_color(shield_color);
            self.dc.DrawRoundedRectangle(
                &shield_outer,
                &self.brush,
                1.4,
                None::<&ID2D1StrokeStyle>,
            );
            let shield_core = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: cx - 2.2,
                    top: cy - 2.5,
                    right: cx + 2.2,
                    bottom: cy + 2.2,
                },
                radiusX: 1.5,
                radiusY: 1.5,
            };
            self.dc.FillRoundedRectangle(&shield_core, &self.brush);
        }

        // 5. Chrome/UU-style white active Display Tab (`显示屏 1 (W×H)` / `虚拟屏`).
        if !layout.display_tab_rect.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::DisplayTab);
            let tab_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: layout.display_tab_rect.left,
                    top: layout.display_tab_rect.top,
                    right: layout.display_tab_rect.right,
                    bottom: layout.display_tab_rect.bottom + 8.0,
                },
                radiusX: 9.0,
                radiusY: 9.0,
            };
            self.set_color(if hovered {
                rgb_hex(0xFC, 0xFD, 0xFF, alpha)
            } else {
                rgba(1.0, 1.0, 1.0, alpha)
            });
            self.dc.FillRoundedRectangle(&tab_rr, &self.brush);

            self.set_color(rgb_hex(0xD4, 0xD8, 0xE0, 0.95 * alpha));
            self.dc
                .DrawRoundedRectangle(&tab_rr, &self.brush, 0.9, None::<&ID2D1StrokeStyle>);

            // Clean white bottom cover strip so the tab merges smoothly into the video top edge.
            self.set_color(rgba(1.0, 1.0, 1.0, alpha));
            let cover = D2D_RECT_F {
                left: layout.display_tab_rect.left + 1.0,
                top: UU_TOP_BAR_HEIGHT_DIP - 2.0,
                right: layout.display_tab_rect.right - 1.0,
                bottom: UU_TOP_BAR_HEIGHT_DIP,
            };
            self.dc.FillRectangle(&cover, &self.brush);

            // Crisp miniature monitor glyph on left side of tab.
            let icon_color = if state.virtual_display {
                rgb_hex(0x00, 0x66, 0xCC, alpha)
            } else {
                rgb_hex(0x1D, 0x1D, 0x1F, 0.85 * alpha)
            };
            self.set_color(icon_color);
            let mon_left = layout.display_tab_rect.left + 11.0;
            let mon_top = layout.display_tab_rect.top + 10.5;
            let screen_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: mon_left,
                    top: mon_top,
                    right: mon_left + 12.0,
                    bottom: mon_top + 8.5,
                },
                radiusX: 1.5,
                radiusY: 1.5,
            };
            self.dc
                .DrawRoundedRectangle(&screen_rr, &self.brush, 1.2, None::<&ID2D1StrokeStyle>);
            let stand = D2D_RECT_F {
                left: mon_left + 3.0,
                top: mon_top + 10.6,
                right: mon_left + 9.0,
                bottom: mon_top + 11.8,
            };
            self.dc.FillRectangle(&stand, &self.brush);

            let tab_label = state.display_tab_label();
            let tab_label_rect = D2D_RECT_F {
                left: mon_left + 17.0,
                top: layout.display_tab_rect.top,
                right: layout.display_tab_rect.right - 8.0,
                bottom: layout.display_tab_rect.bottom,
            };
            self.draw_text_clip(
                &tab_label,
                &self.tab_format,
                tab_label_rect,
                rgb_hex(0x1D, 0x1D, 0x1F, alpha),
            );
        }

        // 6. `+` Virtual Display config popover button.
        if !layout.plus_btn.is_empty() {
            let vd_open = state.active_popover == HudPopoverKind::VirtualDisplay;
            let hovered = state.hovered_button == Some(HudButton::VirtualDisplayToggle);
            if state.virtual_display || vd_open || hovered {
                let rr = D2D1_ROUNDED_RECT {
                    rect: layout.plus_btn.to_d2d(),
                    radiusX: 7.0,
                    radiusY: 7.0,
                };
                self.set_color(if state.virtual_display || vd_open {
                    rgb_hex(0xE4, 0xEF, 0xFF, alpha)
                } else {
                    rgb_hex(0xE0, 0xE3, 0xEB, alpha)
                });
                self.dc.FillRoundedRectangle(&rr, &self.brush);
            }
            let cx = (layout.plus_btn.left + layout.plus_btn.right) * 0.5;
            let cy = (layout.plus_btn.top + layout.plus_btn.bottom) * 0.5;
            self.set_color(if state.virtual_display {
                rgb_hex(0x00, 0x66, 0xCC, alpha)
            } else {
                rgb_hex(0x55, 0x5C, 0x68, alpha)
            });
            let h_bar = D2D_RECT_F {
                left: cx - 5.5,
                top: cy - 0.8,
                right: cx + 5.5,
                bottom: cy + 0.8,
            };
            let v_bar = D2D_RECT_F {
                left: cx - 0.8,
                top: cy - 5.5,
                right: cx + 0.8,
                bottom: cy + 5.5,
            };
            self.dc.FillRectangle(&h_bar, &self.brush);
            self.dc.FillRectangle(&v_bar, &self.brush);
        }

        // 7. Signal strength + monospace `HH:MM:SS` pill (`ConnectStateView`).
        if !layout.connect_state_btn.is_empty() {
            let active = state.active_popover == HudPopoverKind::Stats;
            let hovered = state.hovered_button == Some(HudButton::StatsPopover);
            if active || hovered {
                let rr = D2D1_ROUNDED_RECT {
                    rect: layout.connect_state_btn.to_d2d(),
                    radiusX: 7.0,
                    radiusY: 7.0,
                };
                self.set_color(if active {
                    rgb_hex(0xDC, 0xE1, 0xEA, alpha)
                } else {
                    rgb_hex(0xE2, 0xE5, 0xEC, alpha)
                });
                self.dc.FillRoundedRectangle(&rr, &self.brush);
            }
        }
        if !layout.signal_rect.is_empty() {
            let (active_bars, active_color) = if state.rtt_ms == 0 || state.rtt_ms < 50 {
                (3usize, rgb_hex(0x22, 0xC5, 0x5E, alpha))
            } else if state.rtt_ms < 120 {
                (2usize, rgb_hex(0xF5, 0x9E, 0x0B, alpha))
            } else {
                (1usize, rgb_hex(0xEF, 0x44, 0x44, alpha))
            };
            let muted_color = rgb_hex(0xC7, 0xCD, 0xD6, alpha);
            let heights = [4.5f32, 7.8f32, 11.2f32];
            let bottom = layout.signal_rect.bottom - 2.0;
            for (idx, h) in heights.iter().enumerate() {
                let x = layout.signal_rect.left + (idx as f32) * 4.3;
                let bar_rr = D2D1_ROUNDED_RECT {
                    rect: D2D_RECT_F {
                        left: x,
                        top: bottom - *h,
                        right: x + 2.7,
                        bottom,
                    },
                    radiusX: 1.0,
                    radiusY: 1.0,
                };
                self.set_color(if idx < active_bars {
                    active_color
                } else {
                    muted_color
                });
                self.dc.FillRoundedRectangle(&bar_rr, &self.brush);
            }
        }
        if !layout.telemetry_rect.is_empty() {
            let text_color = if state.mouse_locked || state.view_only {
                rgb_hex(0x00, 0x66, 0xCC, alpha)
            } else {
                rgb_hex(0x3A, 0x3F, 0x47, alpha)
            };
            self.draw_text_clip(
                &state.bar_status_text(),
                &self.mono_format,
                layout.telemetry_rect.to_d2d(),
                text_color,
            );
        }

        // 8. Right-side tool controls + native Windows caption buttons.
        // 8a. Mouse-lock quick unlock pill (visible when mouse lock is active).
        if !layout.mouse_lock_btn.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::MouseLockToggle);
            self.draw_light_button(
                layout.mouse_lock_btn,
                "解锁鼠标",
                if hovered {
                    rgb_hex(0xD6, 0xE6, 0xFF, alpha)
                } else {
                    rgb_hex(0xE6, 0xF0, 0xFF, alpha)
                },
                Some(rgb_hex(0x93, 0xBB, 0xFF, alpha)),
                rgb_hex(0x00, 0x66, 0xCC, alpha),
            );
        }

        // 8b. Audio icon toggle button.
        if !layout.audio_btn.is_empty() {
            let audio_hovered = state.hovered_button == Some(HudButton::AudioToggle);
            let bg = if !state.audio_enabled {
                if audio_hovered {
                    rgb_hex(0xFA, 0xDA, 0xDA, alpha)
                } else {
                    rgb_hex(0xFE, 0xE2, 0xE2, alpha)
                }
            } else if audio_hovered {
                rgb_hex(0xE0, 0xE3, 0xEB, alpha)
            } else {
                rgba(0.0, 0.0, 0.0, 0.0)
            };
            if bg.a > 0.001 {
                let rr = D2D1_ROUNDED_RECT {
                    rect: layout.audio_btn.to_d2d(),
                    radiusX: 7.0,
                    radiusY: 7.0,
                };
                self.set_color(bg);
                self.dc.FillRoundedRectangle(&rr, &self.brush);
            }
            let fg = if state.audio_enabled {
                rgb_hex(0x3A, 0x3F, 0x47, alpha)
            } else {
                rgb_hex(0xD9, 0x30, 0x25, alpha)
            };
            self.draw_speaker_glyph(layout.audio_btn, state.audio_enabled, fg);
        }

        // 8c. `控制中心` button (2-bar toggle glyph + label).
        if !layout.control_center_btn.is_empty() {
            let cc_active =
                state.menu_open || state.hovered_button == Some(HudButton::ControlCenter);
            let bg = if state.menu_open {
                rgb_hex(0xD4, 0xD9, 0xE4, alpha)
            } else if cc_active {
                rgb_hex(0xE0, 0xE3, 0xEB, alpha)
            } else {
                rgba(0.0, 0.0, 0.0, 0.0)
            };
            if bg.a > 0.001 {
                let rr = D2D1_ROUNDED_RECT {
                    rect: layout.control_center_btn.to_d2d(),
                    radiusX: 8.0,
                    radiusY: 8.0,
                };
                self.set_color(bg);
                self.dc.FillRoundedRectangle(&rr, &self.brush);
            }
            let fg = rgb_hex(0x1D, 0x1D, 0x1F, alpha);
            self.draw_toggle_sliders_glyph(
                layout.control_center_btn.left + 8.0,
                (layout.control_center_btn.top + layout.control_center_btn.bottom) * 0.5,
                14.0,
                fg,
            );
            let label_rect = D2D_RECT_F {
                left: layout.control_center_btn.left + 25.0,
                top: layout.control_center_btn.top,
                right: layout.control_center_btn.right - 4.0,
                bottom: layout.control_center_btn.bottom,
            };
            self.draw_text_clip("控制中心", &self.tab_format, label_rect, fg);
        }

        // 8d. Vertical hairline divider before Windows caption controls.
        self.set_color(rgb_hex(0xD5, 0xD9, 0xE2, alpha));
        let sep_rect = D2D_RECT_F {
            left: layout.separator_x,
            top: 11.0,
            right: layout.separator_x + 1.0,
            bottom: (hairline_top - 10.0).max(12.0),
        };
        self.dc.FillRectangle(&sep_rect, &self.brush);

        // 8e. Compatible Windows Native Caption Controls (`—`, `☐`/`❐`, `✕`).
        self.draw_win_caption_controls(state, layout, hairline_top, alpha);
        if bar_bottom_dip < UU_TOP_BAR_HEIGHT_DIP {
            self.dc.PopAxisAlignedClip();
        }
    }

    unsafe fn draw_win_caption_controls(
        &self,
        state: &HudRenderState,
        layout: &HudLayout,
        bottom_y: f32,
        alpha: f32,
    ) {
        let icon_fg = rgb_hex(0x1D, 0x1D, 0x1F, alpha);
        let hover_bg = rgb_hex(0xDC, 0xE0, 0xE8, alpha);
        let bar_bg = rgb_hex(0xEC, 0xEE, 0xF2, alpha);

        // Minimize (`—`)
        let min_r = D2D_RECT_F {
            left: layout.win_minimize_btn.left,
            top: 0.0,
            right: layout.win_minimize_btn.right,
            bottom: bottom_y,
        };
        if state.hovered_button == Some(HudButton::WindowMinimize) {
            self.set_color(hover_bg);
            self.dc.FillRectangle(&min_r, &self.brush);
        }
        let mcx = (min_r.left + min_r.right) * 0.5;
        let mcy = (min_r.top + min_r.bottom) * 0.5;
        self.set_color(icon_fg);
        let min_line = D2D_RECT_F {
            left: mcx - 5.0,
            top: mcy - 0.5,
            right: mcx + 5.0,
            bottom: mcy + 0.7,
        };
        self.dc.FillRectangle(&min_line, &self.brush);

        // Maximize (`☐`) / Restore (`❐`)
        let max_r = D2D_RECT_F {
            left: layout.win_maximize_btn.left,
            top: 0.0,
            right: layout.win_maximize_btn.right,
            bottom: bottom_y,
        };
        let max_hovered = state.hovered_button == Some(HudButton::WindowMaximize);
        if max_hovered {
            self.set_color(hover_bg);
            self.dc.FillRectangle(&max_r, &self.brush);
        }
        let xcx = (max_r.left + max_r.right) * 0.5;
        let xcy = (max_r.top + max_r.bottom) * 0.5;
        if state.maximized {
            // Two overlapping 8×8 rounded squares for Restore (`❐`).
            let back_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: xcx - 2.5,
                    top: xcy - 5.0,
                    right: xcx + 5.5,
                    bottom: xcy + 3.0,
                },
                radiusX: 1.0,
                radiusY: 1.0,
            };
            self.set_color(icon_fg);
            self.dc
                .DrawRoundedRectangle(&back_rr, &self.brush, 1.1, None::<&ID2D1StrokeStyle>);

            let front_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: xcx - 5.0,
                    top: xcy - 2.5,
                    right: xcx + 3.0,
                    bottom: xcy + 5.5,
                },
                radiusX: 1.0,
                radiusY: 1.0,
            };
            self.set_color(if max_hovered { hover_bg } else { bar_bg });
            self.dc.FillRoundedRectangle(&front_rr, &self.brush);
            self.set_color(icon_fg);
            self.dc
                .DrawRoundedRectangle(&front_rr, &self.brush, 1.1, None::<&ID2D1StrokeStyle>);
        } else {
            let box_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: xcx - 4.8,
                    top: xcy - 4.8,
                    right: xcx + 4.8,
                    bottom: xcy + 4.8,
                },
                radiusX: 1.0,
                radiusY: 1.0,
            };
            self.set_color(icon_fg);
            self.dc
                .DrawRoundedRectangle(&box_rr, &self.brush, 1.1, None::<&ID2D1StrokeStyle>);
        }

        // Close (`✕` with native Windows 11 red `#C42B1C` hover)
        let cls_r = D2D_RECT_F {
            left: layout.win_close_btn.left,
            top: 0.0,
            right: layout.win_close_btn.right,
            bottom: bottom_y,
        };
        let close_hovered = state.hovered_button == Some(HudButton::WindowClose);
        if close_hovered {
            self.set_color(rgb_hex(0xC4, 0x2B, 0x1C, alpha));
            self.dc.FillRectangle(&cls_r, &self.brush);
        }
        let close_fg = if close_hovered {
            rgba(1.0, 1.0, 1.0, alpha)
        } else {
            icon_fg
        };
        let close_text_rect = D2D_RECT_F {
            left: cls_r.left,
            top: cls_r.top - 1.0,
            right: cls_r.right,
            bottom: cls_r.bottom,
        };
        self.draw_text_clip("×", &self.symbol_format, close_text_rect, close_fg);
    }

    /// Draws the fullscreen `44×44` draggable dark translucent Floating Ball (`FloatingBallView`).
    unsafe fn draw_floating_ball(&self, state: &HudRenderState, rect: HudRect, alpha: f32) {
        let hovered = state.hovered_button == Some(HudButton::FloatingBall)
            || state.menu_open
            || state.floating_ball_dragging;
        let bg_a = (if hovered { 0.94 } else { 0.86 }) * alpha;
        let rr = D2D1_ROUNDED_RECT {
            rect: rect.to_d2d(),
            radiusX: 12.0,
            radiusY: 12.0,
        };
        self.set_color(rgb_hex(0x1D, 0x1D, 0x1F, bg_a));
        self.dc.FillRoundedRectangle(&rr, &self.brush);

        self.set_color(rgba(1.0, 1.0, 1.0, 0.24 * alpha));
        self.dc
            .DrawRoundedRectangle(&rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);

        let cx = (rect.left + rect.right) * 0.5;
        let cy = (rect.top + rect.bottom) * 0.5;
        self.draw_toggle_sliders_glyph(cx - 10.0, cy, 20.0, rgba(1.0, 1.0, 1.0, 0.95 * alpha));
    }

    /// Draws the UU-style 2-bar toggle-sliders icon used inside `控制中心` and the Floating Ball.
    unsafe fn draw_toggle_sliders_glyph(
        &self,
        left: f32,
        center_y: f32,
        width: f32,
        color: D2D1_COLOR_F,
    ) {
        let bar_h = if width >= 18.0 { 7.0 } else { 5.2 };
        let gap = if width >= 18.0 { 3.2 } else { 2.4 };
        let top_y = center_y - bar_h - gap * 0.5;
        let bot_y = center_y + gap * 0.5;
        let radius = bar_h * 0.5;
        let dot_sz = (bar_h - 3.0).max(2.4);

        self.set_color(color);
        let p1 = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left,
                top: top_y,
                right: left + width,
                bottom: top_y + bar_h,
            },
            radiusX: radius,
            radiusY: radius,
        };
        self.dc
            .DrawRoundedRectangle(&p1, &self.brush, 1.35, None::<&ID2D1StrokeStyle>);
        let d1 = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: left + 2.2,
                top: top_y + (bar_h - dot_sz) * 0.5,
                right: left + 2.2 + dot_sz,
                bottom: top_y + (bar_h + dot_sz) * 0.5,
            },
            radiusX: dot_sz * 0.5,
            radiusY: dot_sz * 0.5,
        };
        self.dc.FillRoundedRectangle(&d1, &self.brush);

        let p2 = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left,
                top: bot_y,
                right: left + width,
                bottom: bot_y + bar_h,
            },
            radiusX: radius,
            radiusY: radius,
        };
        self.dc
            .DrawRoundedRectangle(&p2, &self.brush, 1.35, None::<&ID2D1StrokeStyle>);
        let d2 = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: left + width - 2.2 - dot_sz,
                top: bot_y + (bar_h - dot_sz) * 0.5,
                right: left + width - 2.2,
                bottom: bot_y + (bar_h + dot_sz) * 0.5,
            },
            radiusX: dot_sz * 0.5,
            radiusY: dot_sz * 0.5,
        };
        self.dc.FillRoundedRectangle(&d2, &self.brush);
    }

    unsafe fn draw_speaker_glyph(&self, rect: HudRect, enabled: bool, color: D2D1_COLOR_F) {
        let cx = (rect.left + rect.right) * 0.5;
        let cy = (rect.top + rect.bottom) * 0.5;
        self.set_color(color);

        // Speaker body
        let body = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: cx - 6.0,
                top: cy - 3.2,
                right: cx - 1.5,
                bottom: cy + 3.2,
            },
            radiusX: 1.0,
            radiusY: 1.0,
        };
        self.dc.FillRoundedRectangle(&body, &self.brush);
        let cone = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: cx - 2.5,
                top: cy - 5.2,
                right: cx + 1.0,
                bottom: cy + 5.2,
            },
            radiusX: 1.2,
            radiusY: 1.2,
        };
        self.dc.FillRoundedRectangle(&cone, &self.brush);

        if enabled {
            // Sound wave bars
            let w1 = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: cx + 2.8,
                    top: cy - 3.2,
                    right: cx + 4.2,
                    bottom: cy + 3.2,
                },
                radiusX: 0.7,
                radiusY: 0.7,
            };
            let w2 = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: cx + 5.4,
                    top: cy - 5.2,
                    right: cx + 6.8,
                    bottom: cy + 5.2,
                },
                radiusX: 0.7,
                radiusY: 0.7,
            };
            self.dc.FillRoundedRectangle(&w1, &self.brush);
            self.dc.FillRoundedRectangle(&w2, &self.brush);
        } else {
            // Crisp muted indicator bar on right
            let mute_rect = D2D_RECT_F {
                left: cx + 2.2,
                top: cy - 1.0,
                right: cx + 7.2,
                bottom: cy + 1.0,
            };
            self.dc.FillRectangle(&mute_rect, &self.brush);
        }
    }

    /// Draws the active white rounded in-window popover card (`Security` or `Stats`).
    unsafe fn draw_popover(&self, state: &HudRenderState, pop: &PopoverLayout) {
        // Soft drop shadow layer
        let shadow_rr = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: pop.card.left - 1.0,
                top: pop.card.top + 3.0,
                right: pop.card.right + 1.0,
                bottom: pop.card.bottom + 6.0,
            },
            radiusX: 14.0,
            radiusY: 14.0,
        };
        self.set_color(rgba(0.0, 0.0, 0.0, 0.16));
        self.dc.FillRoundedRectangle(&shadow_rr, &self.brush);

        // Crisp white card surface + subtle hairline border
        let card_rr = D2D1_ROUNDED_RECT {
            rect: pop.card.to_d2d(),
            radiusX: 12.0,
            radiusY: 12.0,
        };
        self.set_color(rgba(1.0, 1.0, 1.0, 0.99));
        self.dc.FillRoundedRectangle(&card_rr, &self.brush);
        self.set_color(rgb_hex(0xE0, 0xE0, 0xE0, 1.0));
        self.dc
            .DrawRoundedRectangle(&card_rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);

        let ink = rgb_hex(0x1D, 0x1D, 0x1F, 1.0);
        let muted = rgb_hex(0x7A, 0x7A, 0x7A, 1.0);
        let div = rgb_hex(0xF0, 0xF0, 0xF0, 1.0);

        match state.active_popover {
            HudPopoverKind::None => {}
            HudPopoverKind::Security => {
                // 1:1 UU PrivacySecurityDetailView (`安全状态`: 防窥模式 / 被控静音 / 自动锁屏)
                let hdr_rect = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 14.0,
                    right: pop.card.left + 140.0,
                    bottom: pop.card.top + 38.0,
                };
                self.draw_text_clip("安全状态", &self.card_title_format, hdr_rect, ink);

                let badge_rect = HudRect::new(
                    pop.card.right - 84.0,
                    pop.card.top + 15.0,
                    pop.card.right - 16.0,
                    pop.card.top + 37.0,
                );
                let (b_text, b_bg, b_fg) = if state.privacy_mode != PrivacyScreenMode::Off {
                    (
                        "已防护",
                        rgb_hex(0xEC, 0xFD, 0xF3, 1.0),
                        rgb_hex(0x15, 0x80, 0x3D, 1.0),
                    )
                } else {
                    (
                        "需关注",
                        rgb_hex(0xFF, 0xF4, 0xE5, 1.0),
                        rgb_hex(0xD9, 0x77, 0x06, 1.0),
                    )
                };
                self.draw_light_button(badge_rect, b_text, b_bg, None, b_fg);

                self.set_color(div);
                let d1 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 46.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 47.0,
                };
                self.dc.FillRectangle(&d1, &self.brush);

                // Row 1: 防窥模式 selector pill (`不启用` / `黑屏防护` / `关闭显示屏`)
                let (priv_label, priv_sub) = match state.privacy_mode {
                    PrivacyScreenMode::Off => ("不启用 ▾", "被控端屏幕未防护，旁人可见"),
                    PrivacyScreenMode::BlankScreen => {
                        ("黑屏防护 ▾", "被控端屏幕已防护，遮挡屏幕内容")
                    }
                    PrivacyScreenMode::CloseDisplay => {
                        ("关闭显示屏 ▾", "被控端屏幕已熄屏，彻底防护隐私")
                    }
                };
                self.draw_popover_select_row(
                    pop.primary_row,
                    "防窥模式",
                    priv_sub,
                    priv_label,
                    state.hovered_button == Some(HudButton::PopoverCyclePrivacyMode),
                );

                self.set_color(div);
                let d2 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 100.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 101.0,
                };
                self.dc.FillRectangle(&d2, &self.brush);

                // Row 2: 被控静音 switch
                self.draw_popover_toggle_row(
                    pop.secondary_row,
                    "被控静音",
                    if state.host_muted { "已静音" } else { "已外放" },
                    state.host_muted,
                    state.hovered_button == Some(HudButton::PopoverToggleHostMuted),
                );

                self.set_color(div);
                let d3 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 148.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 149.0,
                };
                self.dc.FillRectangle(&d3, &self.brush);

                // Row 3: 自动锁屏 switch
                self.draw_popover_toggle_row(
                    pop.tertiary_row,
                    "自动锁屏",
                    if state.auto_lock_on_disconnect {
                        "结束远程自动锁屏"
                    } else {
                        "未开启"
                    },
                    state.auto_lock_on_disconnect,
                    state.hovered_button == Some(HudButton::PopoverToggleAutoLock),
                );
            }
            HudPopoverKind::VirtualDisplay => {
                let hdr_rect = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 14.0,
                    right: pop.card.left + 188.0,
                    bottom: pop.card.top + 38.0,
                };
                self.draw_text_clip("独立虚拟屏与分辨率", &self.card_title_format, hdr_rect, ink);

                let badge_rect = HudRect::new(
                    pop.card.right - 88.0,
                    pop.card.top + 15.0,
                    pop.card.right - 16.0,
                    pop.card.top + 37.0,
                );
                let (b_text, b_bg, b_fg) = if state.virtual_display {
                    (
                        "已启用",
                        rgb_hex(0xE8, 0xF2, 0xFF, 1.0),
                        rgb_hex(0x00, 0x66, 0xCC, 1.0),
                    )
                } else if !state.virtual_display_supported {
                    (
                        "主机未就绪",
                        rgb_hex(0xFF, 0xF4, 0xE5, 1.0),
                        rgb_hex(0xD9, 0x77, 0x06, 1.0),
                    )
                } else {
                    (
                        "未启用",
                        rgb_hex(0xF0, 0xF1, 0xF5, 1.0),
                        rgb_hex(0x6E, 0x6E, 0x73, 1.0),
                    )
                };
                self.draw_light_button(badge_rect, b_text, b_bg, None, b_fg);

                self.set_color(div);
                let d1 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 46.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 47.0,
                };
                self.dc.FillRectangle(&d1, &self.brush);

                let mode_val = match state.vd_draft_mode {
                    ResolutionMode::FollowController => {
                        format!("跟随主控端 ({}×{}) ▾", state.controller_width, state.controller_height)
                    }
                    ResolutionMode::FollowHost => {
                        format!("跟随被控端 ({}×{}) ▾", state.host_native_width, state.host_native_height)
                    }
                    ResolutionMode::Custom => "自定义分辨率 ▾".to_string(),
                };
                self.draw_popover_select_row(
                    pop.primary_row,
                    "分辨率模式",
                    "点击切换主控 / 被控 / 自定义",
                    &mode_val,
                    state.hovered_button == Some(HudButton::PopoverVdCycleResMode),
                );

                let preset_label = WIN_RES_PRESETS
                    .get(state.vd_draft_preset_idx)
                    .map(|p| format!("{} ▾", p.2))
                    .unwrap_or_else(|| "1920×1080 ▾".to_string());
                self.draw_popover_select_row(
                    pop.secondary_row,
                    "目标分辨率",
                    if state.vd_draft_mode == ResolutionMode::Custom {
                        "点击切换常用分辨率"
                    } else {
                        "切换到自定义模式生效"
                    },
                    &preset_label,
                    state.hovered_button == Some(HudButton::PopoverVdCycleCustomRes),
                );

                let hz = WIN_FPS_PRESETS
                    .get(state.vd_draft_fps_idx)
                    .copied()
                    .unwrap_or(60);
                self.draw_popover_select_row(
                    pop.tertiary_row,
                    "刷新率上限",
                    "点击切换 30~240 Hz",
                    &format!("{hz} Hz ▾"),
                    state.hovered_button == Some(HudButton::PopoverVdCycleFps),
                );

                self.set_color(div);
                let d2 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 170.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 171.0,
                };
                self.dc.FillRectangle(&d2, &self.brush);

                if state.virtual_display {
                    let phys_hover =
                        state.hovered_button == Some(HudButton::PopoverVdSwitchPhysical);
                    self.draw_light_button(
                        pop.secondary_btn,
                        "切回物理屏",
                        if phys_hover {
                            rgb_hex(0xE5, 0xE7, 0xEC, 1.0)
                        } else {
                            rgb_hex(0xF5, 0xF5, 0xF7, 1.0)
                        },
                        Some(rgb_hex(0xE0, 0xE0, 0xE0, 1.0)),
                        ink,
                    );
                }

                let apply_hover = state.hovered_button == Some(HudButton::PopoverVdApply);
                let apply_label = if state.virtual_display {
                    "应用虚拟屏配置"
                } else if state.virtual_display_supported {
                    "启用虚拟屏并应用"
                } else {
                    "应用到物理屏"
                };
                self.draw_light_button(
                    pop.action_btn,
                    apply_label,
                    if apply_hover {
                        rgb_hex(0x00, 0x55, 0xB3, 1.0)
                    } else {
                        rgb_hex(0x00, 0x66, 0xCC, 1.0)
                    },
                    None,
                    rgba(1.0, 1.0, 1.0, 1.0),
                );
            }
            HudPopoverKind::Stats => {
                let rtt_str = if state.rtt_ms == 0 {
                    "-- ms".to_string()
                } else {
                    format!("{} ms", state.rtt_ms)
                };
                self.draw_text_clip(
                    &format!("网络延时：{rtt_str}"),
                    &self.card_title_format,
                    D2D_RECT_F {
                        left: pop.card.left + 16.0,
                        top: pop.card.top + 14.0,
                        right: pop.card.right - 16.0,
                        bottom: pop.card.top + 38.0,
                    },
                    ink,
                );

                self.set_color(div);
                let d1 = D2D_RECT_F {
                    left: pop.card.left + 16.0,
                    top: pop.card.top + 44.0,
                    right: pop.card.right - 16.0,
                    bottom: pop.card.top + 45.0,
                };
                self.dc.FillRectangle(&d1, &self.brush);

                let mbps = (state.bitrate_kbps + 500) / 1000;
                let bitrate_str = if state.custom_bitrate_enabled {
                    format!("{mbps} Mbps (自定义)")
                } else {
                    format!("{mbps} Mbps")
                };
                let codec_str = match state.codec {
                    NativeVideoCodec::H264 => "H.264",
                    NativeVideoCodec::Hevc => "H.265 (HEVC)",
                    NativeVideoCodec::Av1 => "AV1",
                };
                let color_str = match state.color_mode {
                    ColorMode::Standard420 => "常规色彩 (4:2:0)",
                    ColorMode::TrueColor444 => "真彩 (4:4:4)",
                    ColorMode::Hdr10 => "HDR (10-bit)",
                };
                let priv_str = match state.privacy_mode {
                    PrivacyScreenMode::Off => "不启用",
                    PrivacyScreenMode::BlankScreen => "黑屏防护",
                    PrivacyScreenMode::CloseDisplay => "关闭显示屏",
                };

                let rows = [
                    ("帧率", format!("{} / {} fps", state.fps, state.target_fps)),
                    ("分辨率", format!("{} × {}", state.video_width, state.video_height)),
                    ("目标码率", bitrate_str),
                    ("连接时长", format_elapsed_duration(state.elapsed_secs)),
                    ("编解码", format!("{codec_str} · D3D11VA")),
                    ("色彩模式", color_str.to_string()),
                    (
                        "显示模式",
                        if state.virtual_display {
                            "独立虚拟屏".to_string()
                        } else {
                            "物理显示器".to_string()
                        },
                    ),
                    ("防窥防护", priv_str.to_string()),
                    (
                        "远程声音",
                        if state.audio_enabled {
                            if state.host_muted {
                                "本机开 · 被控静音".to_string()
                            } else {
                                "本机开 · 被控外放".to_string()
                            }
                        } else {
                            "本机静音".to_string()
                        },
                    ),
                ];

                for (i, (k, v)) in rows.iter().enumerate() {
                    let y = pop.card.top + 52.0 + (i as f32) * 20.5;
                    self.draw_text_clip(
                        k,
                        &self.card_sub_format,
                        D2D_RECT_F {
                            left: pop.card.left + 16.0,
                            top: y,
                            right: pop.card.left + 104.0,
                            bottom: y + 18.0,
                        },
                        muted,
                    );
                    self.draw_text_clip(
                        v,
                        &self.card_value_format,
                        D2D_RECT_F {
                            left: pop.card.left + 96.0,
                            top: y,
                            right: pop.card.right - 16.0,
                            bottom: y + 18.0,
                        },
                        ink,
                    );
                }

                let btn_hover = state.hovered_button == Some(HudButton::PopoverToggleStatsOverlay);
                let (label, bg, fg) = if state.show_stats {
                    (
                        "✓ 常驻显示网络浮层",
                        if btn_hover {
                            rgb_hex(0xD6, 0xE6, 0xFF, 1.0)
                        } else {
                            rgb_hex(0xE6, 0xF0, 0xFF, 1.0)
                        },
                        rgb_hex(0x00, 0x66, 0xCC, 1.0),
                    )
                } else {
                    (
                        "开启常驻网络浮层",
                        if btn_hover {
                            rgb_hex(0xE5, 0xE7, 0xEC, 1.0)
                        } else {
                            rgb_hex(0xF5, 0xF5, 0xF7, 1.0)
                        },
                        ink,
                    )
                };
                self.draw_light_button(pop.action_btn, label, bg, None, fg);
            }
        }
    }

    unsafe fn draw_popover_select_row(
        &self,
        rect: HudRect,
        title: &str,
        subtitle: &str,
        value: &str,
        hovered: bool,
    ) {
        if hovered {
            let rr = D2D1_ROUNDED_RECT {
                rect: rect.to_d2d(),
                radiusX: 8.0,
                radiusY: 8.0,
            };
            self.set_color(rgb_hex(0xF5, 0xF5, 0xF7, 1.0));
            self.dc.FillRoundedRectangle(&rr, &self.brush);
        }
        self.draw_text_clip(
            title,
            &self.tab_format,
            D2D_RECT_F {
                left: rect.left + 6.0,
                top: rect.top + 1.0,
                right: rect.left + 104.0,
                bottom: rect.top + 19.0,
            },
            rgb_hex(0x1D, 0x1D, 0x1F, 1.0),
        );
        self.draw_text_clip(
            subtitle,
            &self.card_sub_format,
            D2D_RECT_F {
                left: rect.left + 6.0,
                top: rect.top + 18.0,
                right: rect.right - 6.0,
                bottom: rect.bottom - 1.0,
            },
            rgb_hex(0x7A, 0x7A, 0x7A, 1.0),
        );
        self.draw_text_clip(
            value,
            &self.card_value_format,
            D2D_RECT_F {
                left: rect.left + 98.0,
                top: rect.top + 1.0,
                right: rect.right - 6.0,
                bottom: rect.top + 19.0,
            },
            rgb_hex(0x00, 0x66, 0xCC, 1.0),
        );
    }

    unsafe fn draw_popover_toggle_row(
        &self,
        rect: HudRect,
        title: &str,
        subtitle: &str,
        checked: bool,
        hovered: bool,
    ) {
        if hovered {
            let rr = D2D1_ROUNDED_RECT {
                rect: rect.to_d2d(),
                radiusX: 8.0,
                radiusY: 8.0,
            };
            self.set_color(rgb_hex(0xF5, 0xF5, 0xF7, 1.0));
            self.dc.FillRoundedRectangle(&rr, &self.brush);
        }
        self.draw_text_clip(
            title,
            &self.tab_format,
            D2D_RECT_F {
                left: rect.left + 6.0,
                top: rect.top + 2.0,
                right: rect.right - 46.0,
                bottom: rect.top + 20.0,
            },
            rgb_hex(0x1D, 0x1D, 0x1F, 1.0),
        );
        self.draw_text_clip(
            subtitle,
            &self.card_sub_format,
            D2D_RECT_F {
                left: rect.left + 6.0,
                top: rect.top + 19.0,
                right: rect.right - 46.0,
                bottom: rect.bottom - 2.0,
            },
            rgb_hex(0x7A, 0x7A, 0x7A, 1.0),
        );

        // Apple-style toggle switch pill
        let sw_w = 34.0;
        let sw_h = 19.0;
        let sw_left = rect.right - sw_w - 6.0;
        let sw_top = (rect.top + rect.bottom - sw_h) * 0.5;
        let track = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: sw_left,
                top: sw_top,
                right: sw_left + sw_w,
                bottom: sw_top + sw_h,
            },
            radiusX: sw_h * 0.5,
            radiusY: sw_h * 0.5,
        };
        self.set_color(if checked {
            rgb_hex(0x00, 0x66, 0xCC, 1.0)
        } else {
            rgb_hex(0xD1, 0xD5, 0xDB, 1.0)
        });
        self.dc.FillRoundedRectangle(&track, &self.brush);

        let knob_sz = 15.0;
        let knob_x = if checked {
            sw_left + sw_w - knob_sz - 2.0
        } else {
            sw_left + 2.0
        };
        let knob = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: knob_x,
                top: sw_top + 2.0,
                right: knob_x + knob_sz,
                bottom: sw_top + 2.0 + knob_sz,
            },
            radiusX: knob_sz * 0.5,
            radiusY: knob_sz * 0.5,
        };
        self.set_color(rgba(1.0, 1.0, 1.0, 1.0));
        self.dc.FillRoundedRectangle(&knob, &self.brush);
    }

    unsafe fn draw_light_button(
        &self,
        rect: HudRect,
        label: &str,
        bg: D2D1_COLOR_F,
        border: Option<D2D1_COLOR_F>,
        fg: D2D1_COLOR_F,
    ) {
        if rect.is_empty() {
            return;
        }
        let rr = D2D1_ROUNDED_RECT {
            rect: rect.to_d2d(),
            radiusX: 7.0,
            radiusY: 7.0,
        };
        if bg.a > 0.001 {
            self.set_color(bg);
            self.dc.FillRoundedRectangle(&rr, &self.brush);
        }
        if let Some(border_color) = border {
            self.set_color(border_color);
            self.dc
                .DrawRoundedRectangle(&rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);
        }
        self.draw_text_clip(label, &self.button_format, rect.to_d2d(), fg);
    }

    unsafe fn draw_stats_overlay(&self, state: &HudRenderState, dip_w: f32, dip_h: f32) {
        let lines = state.stats_overlay_lines();
        let layout =
            StatsOverlayLayout::compute_for_lines(dip_w, dip_h, state.mouse_locked, &lines);

        let card_rr = D2D1_ROUNDED_RECT {
            rect: layout.card.to_d2d(),
            radiusX: 8.0,
            radiusY: 8.0,
        };
        self.set_color(rgba(18.0 / 255.0, 20.0 / 255.0, 26.0 / 255.0, 0.80));
        self.dc.FillRoundedRectangle(&card_rr, &self.brush);

        self.set_color(rgba(1.0, 1.0, 1.0, 0.12));
        self.dc
            .DrawRoundedRectangle(&card_rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);

        for (idx, line) in lines.iter().enumerate() {
            let row_top = layout.card.top + layout.pad_y + (idx as f32) * layout.line_height;
            let row_rect = D2D_RECT_F {
                left: layout.card.left + layout.pad_x,
                top: row_top,
                right: layout.card.right - layout.pad_x,
                bottom: row_top + layout.line_height,
            };
            let is_lock_hint = state.mouse_locked && idx + 1 == lines.len();
            let fg = if is_lock_hint {
                rgba(125.0 / 255.0, 211.0 / 255.0, 252.0 / 255.0, 0.96)
            } else {
                rgba(242.0 / 255.0, 244.0 / 255.0, 248.0 / 255.0, 0.95)
            };
            self.draw_text_clip(line, &self.mono_format, row_rect, fg);
        }
    }

    #[inline]
    unsafe fn draw_text_clip(
        &self,
        text: &str,
        format: &IDWriteTextFormat,
        rect: D2D_RECT_F,
        color: D2D1_COLOR_F,
    ) {
        let mut scratch = self.utf16_scratch.borrow_mut();
        scratch.clear();
        scratch.extend(text.encode_utf16());
        self.set_color(color);
        self.dc.DrawText(
            &scratch,
            format,
            &rect,
            &self.brush,
            D2D1_DRAW_TEXT_OPTIONS_CLIP,
            DWRITE_MEASURING_MODE_NATURAL,
        );
    }

    #[inline]
    unsafe fn set_color(&self, color: D2D1_COLOR_F) {
        self.brush.SetColor(&color);
    }
}

unsafe fn create_text_format(
    factory: &IDWriteFactory,
    font_family: windows::core::PCWSTR,
    size_dip: f32,
    weight: windows::Win32::Graphics::DirectWrite::DWRITE_FONT_WEIGHT,
    alignment: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
) -> Result<IDWriteTextFormat, NativePlayerError> {
    let fmt = factory
        .CreateTextFormat(
            font_family,
            None::<&IDWriteFontCollection>,
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            size_dip,
            w!(""),
        )
        .map_err(|e| NativePlayerError::InitFailed(format!("CreateTextFormat failed: {e}")))?;
    let _ = fmt.SetTextAlignment(alignment);
    let _ = fmt.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    let _ = fmt.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    Ok(fmt)
}

#[inline]
const fn rgba(r: f32, g: f32, b: f32, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F { r, g, b, a }
}

#[inline]
const fn rgb_hex(r: u8, g: u8, b: u8, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: r as f32 / 255.0,
        g: g as f32 / 255.0,
        b: b as f32 / 255.0,
        a,
    }
}

/// Headless verification that Direct2D 1.1 factory and DirectWrite text formats (UI + Consolas)
/// initialize cleanly.
pub fn probe_d2d_hud_resources() -> Result<(), NativePlayerError> {
    unsafe {
        let _d2d_factory: ID2D1Factory1 =
            D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None).map_err(|e| {
                NativePlayerError::InitFailed(format!("D2D1CreateFactory failed: {e}"))
            })?;
        let dwrite: IDWriteFactory =
            DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED).map_err(|e| {
                NativePlayerError::InitFailed(format!("DWriteCreateFactory failed: {e}"))
            })?;
        let _ui_fmt = create_text_format(
            &dwrite,
            w!("Segoe UI"),
            12.0,
            DWRITE_FONT_WEIGHT_MEDIUM,
            DWRITE_TEXT_ALIGNMENT_CENTER,
        )?;
        let _mono_fmt = create_text_format(
            &dwrite,
            w!("Consolas"),
            11.0,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
        )?;
        let _ = _d2d_factory.as_raw();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_caption_edges_belong_only_to_the_right_button() {
        let layout = HudLayout::compute(1280.0, false);
        for (left, right, expected) in [
            (
                layout.win_minimize_btn,
                layout.win_maximize_btn,
                HudButton::WindowMaximize,
            ),
            (
                layout.win_maximize_btn,
                layout.win_close_btn,
                HudButton::WindowClose,
            ),
        ] {
            let x = left.right;
            let y = (left.top + left.bottom) * 0.5;
            assert_eq!(x, right.left);
            assert!(!left.contains(x, y));
            assert!(right.contains(x, y));
            assert!(!right.contains(x, right.bottom));
            assert_eq!(layout.hit_test_button(x, y), Some(expected));
        }
    }

    #[test]
    fn top_bar_hairline_is_one_physical_pixel() {
        assert_eq!(top_bar_hairline_height_dip(96.0), 1.0);
        assert_eq!(top_bar_hairline_height_dip(144.0), 96.0 / 144.0);
        assert_eq!(top_bar_hairline_height_dip(192.0), 0.5);
    }

    #[test]
    fn docked_bar_ends_at_the_physical_video_boundary() {
        let state = HudRenderState::new(String::new(), 1280, 720, 60, false);
        for (dpi, full_height) in [
            (96.0, 40),
            (120.0, 50),
            (144.0, 60),
            (168.0, 70),
            (192.0, 80),
            (100.0, 42), // 41.67 px rounds up.
        ] {
            for height in [0, 1, 2, 17, full_height, full_height + 1, 720] {
                let offset = state.video_top_offset_px(height, dpi);
                assert_eq!(offset, full_height.min(height.saturating_sub(1)));
                assert_eq!(
                    docked_bar_bottom_dip(&state, height, dpi),
                    offset as f32 * (96.0 / dpi.max(96.0)),
                    "height {height}, dpi {dpi}"
                );
            }
        }
    }
}
