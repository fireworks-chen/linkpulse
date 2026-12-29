//! Direct2D 1.1 + DirectWrite native UU-style streaming window HUD drawn directly onto the D3D11
//! SwapChain backbuffer.
//!
//! Layout & visual design (1:1 UU Remote, single unified frameless top bar, zero VIP/commercial items):
//! 1. **Single Unified Top 34px Light-Gray Bar (`#F4F6F9`, bottom 1px hairline `#E5E7EC`)**:
//!    - Windowed (unlocked): replaces the OS titlebar completely (`WM_NCCALCSIZE`), permanently
//!      docked at top (`y = 0..34 DIP`), offsetting video viewport cleanly below; blank space acts
//!      as native `HTCAPTION` for dragging, double-click maximize/restore, and Aero Snap.
//!    - Fullscreen / mouse-locked: overlaid smoothly on top-edge hover via `HudHoverController`,
//!      preserving zero Direct2D draw overhead when collapsed (and stats overlay disabled).
//!    - Left: blue LinkPulse mini badge + device name + white rounded `显示屏 1` tab + 3-bar signal
//!      strength indicator + monospace elapsed duration (`HH:MM:SS`).
//!    - Right: (mouse-lock pill when locked) + audio quick-toggle + `控制中心` pill button (opens
//!      native cascading Win32 `TrackPopupMenuEx`) + fullscreen toggle + hairline divider + native
//!      vector window controls (`─` minimize, `□`/`❐` maximize/restore, `✕` close/disconnect).
//! 2. **Bottom-Right Network Stats Overlay (`StatisticsBall`, default visible, toggled via `控制中心 -> 更多`)**:
//!    - Compact dark translucent monospace card (`rgba(18, 20, 26, 0.78)`, `6px` radius, `14 DIP`
//!      from bottom-right corner, `Consolas` `11 DIP`), completely click-through so it never steals
//!      remote mouse input.
//!
//! Architectural invariants:
//! - NEVER creates a `WS_EX_LAYERED` child/floating window (preserves DWM DirectFlip / Independent Flip).
//! - NEVER uses WebView2.
//! - Zero Direct2D `BeginDraw` overhead when both top bar and stats overlay are inactive.

use std::mem::ManuallyDrop;

use windows::core::{w, Interface};
use windows_numerics::Vector2;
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
    DWRITE_WORD_WRAPPING_NO_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::{IDXGIDevice, IDXGISurface, IDXGISwapChain1};

use crate::sys_windows::input_raw::{ESCAPE_SHORTCUT, MOUSE_LOCK_SHORTCUT};
use crate::NativePlayerError;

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

/// Converts the 34 DIP UU top bar height into physical client pixels clamped safely below `client_h_px`.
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

/// Height of the UU-style top control bar in DIPs.
pub const UU_TOP_BAR_HEIGHT_DIP: f32 = 34.0;

/// Top-edge hover trigger band height in DIPs when the top bar is collapsed in fullscreen.
pub const HUD_TRIGGER_ZONE_DIP: f32 = 14.0;

/// Expanded hover keep-open band height in DIPs in fullscreen.
pub const HUD_KEEP_OPEN_ZONE_DIP: f32 = 52.0;

/// Margin from the bottom-right viewport edges for the `StatisticsBall` network stats overlay.
pub const STATS_OVERLAY_MARGIN_DIP: f32 = 14.0;

/// Interactive buttons inside the native Direct2D top bar (plus legacy action variants retained
/// for direct testability and action dispatch compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudButton {
    ControlCenter,
    AudioToggle,
    ViewOnlyToggle,
    MouseLockToggle,
    SendCtrlAltDel,
    FullscreenToggle,
    Minimize,
    MaximizeRestore,
    Disconnect,
}

impl HudButton {
    /// Returns `true` for far-right native window caption buttons (`─`, `□`/`❐`, `✕`).
    #[inline]
    pub const fn is_window_chrome(self) -> bool {
        matches!(self, Self::Minimize | Self::MaximizeRestore | Self::Disconnect)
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

/// Snapshot of runtime state rendered by the native UU Direct2D HUD + network stats overlay.
#[derive(Debug, Clone)]
pub struct HudRenderState {
    pub device_name: String,
    pub rtt_ms: u32,
    pub fps: u32,
    pub video_width: u32,
    pub video_height: u32,
    pub audio_enabled: bool,
    pub view_only: bool,
    pub fullscreen: bool,
    pub maximized: bool,
    pub mouse_locked: bool,
    pub opacity: f32,
    pub hovered_button: Option<HudButton>,
    pub show_stats: bool,
    pub elapsed_secs: u64,
    pub menu_open: bool,
}

impl HudRenderState {
    pub fn new(device_name: String, width: u32, height: u32, fps: u32, view_only: bool) -> Self {
        Self {
            device_name,
            rtt_ms: 0,
            fps,
            video_width: width,
            video_height: height,
            audio_enabled: true,
            view_only,
            fullscreen: false,
            maximized: false,
            mouse_locked: false,
            opacity: 0.0,
            hovered_button: None,
            show_stats: true,
            elapsed_secs: 0,
            menu_open: false,
        }
    }

    /// Returns `true` when the 34px top bar is permanently docked above the video viewport
    /// (windowed mode while mouse is not locked).
    #[inline]
    pub fn is_bar_docked(&self) -> bool {
        !self.fullscreen && !self.mouse_locked
    }

    /// Effective top-bar opacity: always `1.0` when docked or when the native Control Center
    /// menu is open, otherwise smoothly driven by `HudHoverController` (`self.opacity`).
    #[inline]
    pub fn effective_bar_opacity(&self) -> f32 {
        if self.is_bar_docked() || self.menu_open {
            1.0
        } else {
            self.opacity.clamp(0.0, 1.0)
        }
    }

    /// Returns `true` if the 34px top bar should be rendered and receive pointer hit-testing.
    #[inline]
    pub fn is_bar_visible(&self) -> bool {
        self.effective_bar_opacity() > 0.001
    }

    /// Returns `true` if either the 34px top bar or the bottom-right stats card needs drawing.
    #[inline]
    pub fn has_visible_overlay(&self) -> bool {
        self.is_bar_visible() || self.show_stats
    }

    /// Vertical pixel offset reserved for the docked 34px top bar above the D3D11 video viewport.
    /// Returns `0` in fullscreen or mouse-locked mode so video fills 100% of the surface.
    #[inline]
    pub fn video_top_offset_px(&self, client_h_px: u32, dpi: f32) -> u32 {
        if self.is_bar_docked() {
            compute_top_bar_offset_px(client_h_px, dpi)
        } else {
            0
        }
    }

    /// Compact single-line telemetry summary string (also preserves shortcut contract assertions).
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

    /// Compact readout displayed next to the signal bars inside the 34px top bar.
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

    /// Vertical UU `StatisticsBall` readout lines rendered in the bottom-right translucent card.
    pub fn stats_overlay_lines(&self) -> Vec<String> {
        let rtt = if self.rtt_ms == 0 {
            "-- ms".to_string()
        } else {
            format!("{} ms", self.rtt_ms)
        };
        let mut lines = vec![
            format_elapsed_duration(self.elapsed_secs),
            "UDP P2P".to_string(),
            format!("{} fps", self.fps),
            rtt,
            format_resolution_badge(self.video_width, self.video_height),
        ];
        if self.mouse_locked {
            lines.push(mouse_lock_shortcut_badge());
        }
        lines
    }
}

/// Pure DIP geometry of the 34px UU top bar and its interactive buttons (shared between
/// Direct2D rendering and Win32 pointer hit-testing).
#[derive(Debug, Clone, Copy)]
pub struct HudLayout {
    /// Full 34px top bar bounds `(0, 0, dip_width, 34)` (alias kept as `capsule` for compatibility).
    pub capsule: HudRect,
    /// Blue LinkPulse mini badge on the far left.
    pub badge_rect: HudRect,
    /// Device name text rect beside the mini badge.
    pub device_name_rect: HudRect,
    /// Active white rounded display tab (`显示屏 1`).
    pub display_tab_rect: HudRect,
    /// 3-bar signal strength icon rect.
    pub signal_rect: HudRect,
    /// Elapsed time (and mouse-lock shortcut badge when locked) rect.
    pub telemetry_rect: HudRect,
    /// Hairline vertical divider between session actions (`全屏`) and window caption controls.
    pub separator_x: f32,
    /// Active mouse-lock unlock pill (visible when `mouse_locked == true`).
    pub mouse_lock_btn: HudRect,
    /// Audio quick-toggle pill.
    pub audio_btn: HudRect,
    /// `控制中心` pill button opening the native Win32 cascading menu.
    pub control_center_btn: HudRect,
    /// Fullscreen / windowed quick-toggle pill.
    pub fullscreen_btn: HudRect,
    /// Window minimize (`─`) caption button.
    pub minimize_btn: HudRect,
    /// Window maximize / restore (`□` / `❐`) caption button (empty in fullscreen mode).
    pub maximize_btn: HudRect,
    /// Far-right window close / disconnect (`✕`) caption button.
    pub disconnect_btn: HudRect,
}

impl HudLayout {
    /// Computes the 34px UU top bar layout in DIPs for a windowed viewport of width `dip_width`.
    pub fn compute(dip_width: f32, mouse_locked: bool) -> Self {
        Self::compute_for_mode(dip_width, mouse_locked, false)
    }

    /// Computes the 34px UU top bar layout in DIPs for either windowed (`fullscreen == false`)
    /// or borderless fullscreen (`fullscreen == true`) mode.
    pub fn compute_for_mode(dip_width: f32, mouse_locked: bool, fullscreen: bool) -> Self {
        const BAR_H: f32 = UU_TOP_BAR_HEIGHT_DIP;
        const PAD_X: f32 = 10.0;
        const BTN_H: f32 = 24.0;
        const BTN_TOP: f32 = (BAR_H - BTN_H) * 0.5;
        const BTN_BOTTOM: f32 = BTN_TOP + BTN_H;
        const BTN_GAP: f32 = 6.0;
        const WIN_BTN_W: f32 = 38.0;
        const WIN_BTN_BOTTOM: f32 = BAR_H - 1.0;

        let safe_w = dip_width.max(320.0);
        let capsule = HudRect::new(0.0, 0.0, safe_w, BAR_H);

        // Far-right native window caption controls (`─`, `□`/`❐`, `✕`), flush to top-right
        // edge so Fitts's Law corner hits work effortlessly when maximized.
        let mut right_cursor = safe_w;
        let disconnect_btn = HudRect::new(
            right_cursor - WIN_BTN_W,
            0.0,
            right_cursor,
            WIN_BTN_BOTTOM,
        );
        right_cursor = disconnect_btn.left;

        let maximize_btn = if fullscreen {
            HudRect::empty()
        } else {
            let rect = HudRect::new(right_cursor - WIN_BTN_W, 0.0, right_cursor, WIN_BTN_BOTTOM);
            right_cursor = rect.left;
            rect
        };

        let minimize_btn = HudRect::new(
            right_cursor - WIN_BTN_W,
            0.0,
            right_cursor,
            WIN_BTN_BOTTOM,
        );
        let separator_x = minimize_btn.left - 8.0;

        // Session quick-controls left of the hairline divider (laid out right-to-left).
        let fullscreen_w = 48.0;
        let control_center_w = 88.0;
        let audio_w = 54.0;
        let mouse_lock_w = 66.0;

        right_cursor = separator_x - 8.0;
        let fullscreen_btn = HudRect::new(
            right_cursor - fullscreen_w,
            BTN_TOP,
            right_cursor,
            BTN_BOTTOM,
        );
        right_cursor = fullscreen_btn.left - BTN_GAP;

        let control_center_btn = HudRect::new(
            right_cursor - control_center_w,
            BTN_TOP,
            right_cursor,
            BTN_BOTTOM,
        );
        right_cursor = control_center_btn.left - BTN_GAP;

        let audio_btn = HudRect::new(right_cursor - audio_w, BTN_TOP, right_cursor, BTN_BOTTOM);

        let (mouse_lock_btn, right_cluster_left) = if mouse_locked {
            let ml_right = audio_btn.left - BTN_GAP;
            let ml = HudRect::new(ml_right - mouse_lock_w, BTN_TOP, ml_right, BTN_BOTTOM);
            (ml, ml.left)
        } else {
            (HudRect::empty(), audio_btn.left)
        };

        // Left-aligned identity, display tab, signal indicator, and elapsed duration.
        let badge_rect = HudRect::new(PAD_X, 8.0, PAD_X + 18.0, 26.0);
        let name_left = badge_rect.right + 7.0;

        let tab_w = 82.0;
        let signal_w = 14.0;
        let desired_tel_w = if mouse_locked { 236.0 } else { 108.0 };

        // Shrink device_name gracefully on narrow windows so it never collides with right controls.
        let fixed_after_name = 10.0 + tab_w + 10.0 + signal_w + 6.0 + desired_tel_w + 8.0;
        let max_name_w = (right_cluster_left - name_left - fixed_after_name).clamp(0.0, 128.0);
        let device_name_rect = if max_name_w >= 24.0 {
            HudRect::new(name_left, 0.0, name_left + max_name_w, BAR_H)
        } else {
            HudRect::empty()
        };

        let tab_left = if device_name_rect.is_empty() {
            name_left + 2.0
        } else {
            device_name_rect.right + 10.0
        };
        let tab_right = (tab_left + tab_w).min((right_cluster_left - 8.0).max(tab_left));
        let display_tab_rect = if tab_right - tab_left >= 40.0 {
            HudRect::new(tab_left, BTN_TOP, tab_right, BTN_BOTTOM)
        } else {
            HudRect::empty()
        };

        let sig_left = if display_tab_rect.is_empty() {
            tab_left
        } else {
            display_tab_rect.right + 10.0
        };
        let signal_rect = if sig_left + signal_w <= right_cluster_left - 8.0 {
            HudRect::new(sig_left, 10.0, sig_left + signal_w, 24.0)
        } else {
            HudRect::empty()
        };

        let tel_left = if signal_rect.is_empty() {
            sig_left
        } else {
            signal_rect.right + 6.0
        };
        let tel_right = (tel_left + desired_tel_w).min((right_cluster_left - 8.0).max(tel_left));
        let telemetry_rect = HudRect::new(tel_left, 0.0, tel_right, BAR_H);

        Self {
            capsule,
            badge_rect,
            device_name_rect,
            display_tab_rect,
            signal_rect,
            telemetry_rect,
            separator_x,
            mouse_lock_btn,
            audio_btn,
            control_center_btn,
            fullscreen_btn,
            minimize_btn,
            maximize_btn,
            disconnect_btn,
        }
    }

    /// Hit-tests a pointer coordinate `(dip_x, dip_y)` against interactive top-bar buttons.
    pub fn hit_test_button(&self, dip_x: f32, dip_y: f32) -> Option<HudButton> {
        if self.disconnect_btn.contains(dip_x, dip_y) {
            Some(HudButton::Disconnect)
        } else if self.maximize_btn.contains(dip_x, dip_y) {
            Some(HudButton::MaximizeRestore)
        } else if self.minimize_btn.contains(dip_x, dip_y) {
            Some(HudButton::Minimize)
        } else if self.fullscreen_btn.contains(dip_x, dip_y) {
            Some(HudButton::FullscreenToggle)
        } else if self.control_center_btn.contains(dip_x, dip_y) {
            Some(HudButton::ControlCenter)
        } else if self.audio_btn.contains(dip_x, dip_y) {
            Some(HudButton::AudioToggle)
        } else if self.mouse_lock_btn.contains(dip_x, dip_y) {
            Some(HudButton::MouseLockToggle)
        } else {
            None
        }
    }

    /// Returns `true` if `(dip_x, dip_y)` lies inside the 34px top bar (excludes bottom edge
    /// boundary `dip_y >= 34.0` so row 0 of the video area right below never overlaps the bar).
    pub fn contains_capsule(&self, dip_x: f32, dip_y: f32) -> bool {
        self.capsule.contains(dip_x, dip_y)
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
        const PAD_X: f32 = 10.0;
        const PAD_Y: f32 = 7.0;
        const LINE_H: f32 = 15.5;

        let card_w = if mouse_locked { 194.0 } else { 98.0 };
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

/// Manages top-edge hover expansion, dwell delay, and smooth opacity animation (used in
/// fullscreen and mouse-locked modes so the 34px bar slides in smoothly on top-edge hover and
/// collapses to zero draw cost when unused).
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

    /// Forces the top bar briefly visible (e.g., after an escape chord or mode change).
    pub fn nudge_reveal(&mut self, dwell_secs: f32) {
        self.expanded = true;
        self.dwell_remaining_secs = self.dwell_remaining_secs.max(dwell_secs);
    }

    /// Resets hover animation state to collapsed (e.g. when switching back to docked windowed mode).
    pub fn reset_collapsed(&mut self) {
        self.expanded = false;
        self.pointer_inside_zone = false;
        self.dwell_remaining_secs = 0.0;
        self.opacity = 0.0;
    }

    /// Updates hover state from a client pointer coordinate in DIPs.
    /// Returns `true` if expansion state toggled and requires scheduling a timer/repaint.
    pub fn on_pointer_move(
        &mut self,
        dip_x: f32,
        dip_y: f32,
        dip_width: f32,
        mouse_locked: bool,
    ) -> bool {
        if mouse_locked {
            // Never accidentally reveal HUD while relative mouse lock is active.
            self.pointer_inside_zone = false;
            return false;
        }

        let in_x = dip_x >= 0.0 && dip_x <= dip_width.max(1.0);
        let in_keep_open_band = in_x && dip_y >= 0.0 && dip_y <= HUD_KEEP_OPEN_ZONE_DIP;

        let was_expanded = self.expanded;
        if self.expanded {
            if in_keep_open_band {
                self.pointer_inside_zone = true;
                self.dwell_remaining_secs = 0.35;
            } else {
                self.pointer_inside_zone = false;
            }
        } else if in_x && dip_y >= 0.0 && dip_y <= HUD_TRIGGER_ZONE_DIP {
            self.expanded = true;
            self.pointer_inside_zone = true;
            self.dwell_remaining_secs = 0.35;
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
    mono_format: IDWriteTextFormat,
    brush: ID2D1SolidColorBrush,
    target_bitmap: Option<ID2D1Bitmap1>,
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
                12.0,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let tab_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                11.5,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let button_format = create_text_format(
                &dwrite_factory,
                w!("Segoe UI"),
                11.5,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_CENTER,
            )?;
            let mono_format = create_text_format(
                &dwrite_factory,
                w!("Consolas"),
                11.0,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_TEXT_ALIGNMENT_LEADING,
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
                mono_format,
                brush,
                target_bitmap: None,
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

    /// Draws the 34px UU light-gray top bar and/or bottom-right `StatisticsBall` network stats
    /// overlay directly onto the SwapChain backbuffer.
    /// Zero Direct2D draw cost when both overlays are inactive.
    pub(crate) fn draw(
        &self,
        state: &HudRenderState,
        client_w_px: u32,
        client_h_px: u32,
        dpi: f32,
    ) {
        let bar_alpha = state.effective_bar_opacity();
        let draw_bar = bar_alpha > 0.001;
        let draw_stats = state.show_stats;

        if (!draw_bar && !draw_stats)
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

        unsafe {
            self.dc.SetDpi(safe_dpi, safe_dpi);
            self.dc.BeginDraw();

            if draw_bar && bar_bottom_dip > 0.0 {
                self.draw_top_bar(state, dip_w, bar_bottom_dip, safe_dpi, bar_alpha);
            }

            if draw_stats {
                self.draw_stats_overlay(state, dip_w, dip_h);
            }

            let _ = self.dc.EndDraw(None, None);
        }
    }

    unsafe fn draw_top_bar(
        &self,
        state: &HudRenderState,
        dip_w: f32,
        bar_bottom_dip: f32,
        dpi: f32,
        alpha: f32,
    ) {
        let layout = HudLayout::compute_for_mode(dip_w, state.mouse_locked, state.fullscreen);
        let hairline_h = top_bar_hairline_height_dip(dpi);
        let hairline_top = (bar_bottom_dip - hairline_h).max(0.0);

        // 1. Top 34px light-gray bar background (#F4F6F9) + bottom 1px hairline (#E5E7EC)
        //    aligned cleanly to the exact physical video viewport boundary at any DPI.
        self.set_color(rgb_hex(0xF4, 0xF6, 0xF9, alpha));
        let bar_d2d = D2D_RECT_F {
            left: 0.0,
            top: 0.0,
            right: dip_w,
            bottom: bar_bottom_dip,
        };
        self.dc.FillRectangle(&bar_d2d, &self.brush);

        self.set_color(rgb_hex(0xE5, 0xE7, 0xEC, alpha));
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

        // 2. LinkPulse mini blue badge (#266EFF, radius 4.5, crisp white "LP").
        let badge_rr = D2D1_ROUNDED_RECT {
            rect: layout.badge_rect.to_d2d(),
            radiusX: 4.5,
            radiusY: 4.5,
        };
        self.set_color(rgb_hex(0x26, 0x6E, 0xFF, alpha));
        self.dc.FillRoundedRectangle(&badge_rr, &self.brush);

        let lp_utf16: Vec<u16> = "LP".encode_utf16().collect();
        self.set_color(rgba(1.0, 1.0, 1.0, 0.98 * alpha));
        let badge_d2d = layout.badge_rect.to_d2d();
        self.dc.DrawText(
            &lp_utf16,
            &self.badge_format,
            &badge_d2d,
            &self.brush,
            D2D1_DRAW_TEXT_OPTIONS_CLIP,
            DWRITE_MEASURING_MODE_NATURAL,
        );

        // 3. Device name (#1F2329).
        if !layout.device_name_rect.is_empty() {
            let name = if state.device_name.is_empty() {
                "瞬连 LinkPulse"
            } else {
                state.device_name.as_str()
            };
            let name_utf16: Vec<u16> = name.encode_utf16().collect();
            self.set_color(rgb_hex(0x1F, 0x23, 0x29, alpha));
            let name_d2d = layout.device_name_rect.to_d2d();
            self.dc.DrawText(
                &name_utf16,
                &self.title_format,
                &name_d2d,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }

        // 4. White rounded active display tab `显示屏 1` (#FFFFFF, 1px #E5E7EC, radius 6px).
        if !layout.display_tab_rect.is_empty() {
            let tab_rr = D2D1_ROUNDED_RECT {
                rect: layout.display_tab_rect.to_d2d(),
                radiusX: 6.0,
                radiusY: 6.0,
            };
            self.set_color(rgba(1.0, 1.0, 1.0, alpha));
            self.dc.FillRoundedRectangle(&tab_rr, &self.brush);

            self.set_color(rgb_hex(0xE5, 0xE7, 0xEC, alpha));
            self.dc
                .DrawRoundedRectangle(&tab_rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);

            // Crisp miniature monitor icon on left edge of tab.
            let icon_color = if state.view_only {
                rgb_hex(0x26, 0x6E, 0xFF, alpha)
            } else {
                rgb_hex(0x1F, 0x23, 0x29, 0.85 * alpha)
            };
            self.set_color(icon_color);
            let mon_left = layout.display_tab_rect.left + 8.0;
            let mon_top = layout.display_tab_rect.top + 6.5;
            let screen_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: mon_left,
                    top: mon_top,
                    right: mon_left + 11.0,
                    bottom: mon_top + 8.0,
                },
                radiusX: 1.5,
                radiusY: 1.5,
            };
            self.dc
                .DrawRoundedRectangle(&screen_rr, &self.brush, 1.15, None::<&ID2D1StrokeStyle>);
            let stand_base = D2D_RECT_F {
                left: mon_left + 2.5,
                top: mon_top + 10.0,
                right: mon_left + 8.5,
                bottom: mon_top + 11.1,
            };
            self.dc.FillRectangle(&stand_base, &self.brush);

            let tab_label_rect = D2D_RECT_F {
                left: mon_left + 15.0,
                top: layout.display_tab_rect.top,
                right: layout.display_tab_rect.right - 4.0,
                bottom: layout.display_tab_rect.bottom,
            };
            let tab_utf16: Vec<u16> = "显示屏 1".encode_utf16().collect();
            self.set_color(rgb_hex(0x1F, 0x23, 0x29, alpha));
            self.dc.DrawText(
                &tab_utf16,
                &self.tab_format,
                &tab_label_rect,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }

        // 5. Compact 3-bar signal strength indicator.
        if !layout.signal_rect.is_empty() {
            let (active_bars, active_color) = if state.rtt_ms == 0 || state.rtt_ms < 50 {
                (3usize, rgb_hex(0x22, 0xC5, 0x5E, alpha))
            } else if state.rtt_ms < 120 {
                (2usize, rgb_hex(0xF5, 0x9E, 0x0B, alpha))
            } else {
                (1usize, rgb_hex(0xEF, 0x44, 0x44, alpha))
            };
            let muted_color = rgb_hex(0xCB, 0xD5, 0xE1, alpha);
            let heights = [4.5f32, 7.5f32, 10.5f32];
            let bottom = layout.signal_rect.bottom - 1.5;
            for (idx, h) in heights.iter().enumerate() {
                let x = layout.signal_rect.left + (idx as f32) * 4.2;
                let bar_rr = D2D1_ROUNDED_RECT {
                    rect: D2D_RECT_F {
                        left: x,
                        top: bottom - *h,
                        right: x + 2.6,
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

        // 6. Monospace elapsed duration (+ mouse-lock / view-only hint when active).
        if !layout.telemetry_rect.is_empty() {
            let status_utf16: Vec<u16> = state.bar_status_text().encode_utf16().collect();
            let text_color = if state.mouse_locked || state.view_only {
                rgb_hex(0x26, 0x6E, 0xFF, alpha)
            } else {
                rgb_hex(0x55, 0x5C, 0x68, alpha)
            };
            self.set_color(text_color);
            let tel_d2d = layout.telemetry_rect.to_d2d();
            self.dc.DrawText(
                &status_utf16,
                &self.mono_format,
                &tel_d2d,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }

        // 7. Right-side action controls.
        // 7a. Mouse-lock unlock pill (only visible when mouse lock is active).
        if !layout.mouse_lock_btn.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::MouseLockToggle);
            self.draw_light_button(
                layout.mouse_lock_btn,
                "解锁鼠标",
                if hovered {
                    rgb_hex(0xD6, 0xE6, 0xFF, alpha)
                } else {
                    rgb_hex(0xE8, 0xF2, 0xFF, alpha)
                },
                Some(rgb_hex(0x93, 0xBB, 0xFF, alpha)),
                rgb_hex(0x26, 0x6E, 0xFF, alpha),
            );
        }

        // 7b. Audio quick-toggle pill.
        let audio_hovered = state.hovered_button == Some(HudButton::AudioToggle);
        let (audio_label, audio_bg, audio_border, audio_fg) = if state.audio_enabled {
            (
                "声音",
                if audio_hovered {
                    rgb_hex(0xE5, 0xE9, 0xF0, alpha)
                } else {
                    rgba(0.0, 0.0, 0.0, 0.0)
                },
                None,
                rgb_hex(0x1F, 0x23, 0x29, alpha),
            )
        } else {
            (
                "静音",
                if audio_hovered {
                    rgb_hex(0xFA, 0xDA, 0xDA, alpha)
                } else {
                    rgb_hex(0xFE, 0xE2, 0xE2, alpha)
                },
                Some(rgb_hex(0xF5, 0xB8, 0xB8, alpha)),
                rgb_hex(0xDC, 0x26, 0x26, alpha),
            )
        };
        self.draw_light_button(
            layout.audio_btn,
            audio_label,
            audio_bg,
            audio_border,
            audio_fg,
        );

        // 7c. `控制中心` pill button (primary UU control hub).
        let cc_active =
            state.menu_open || state.hovered_button == Some(HudButton::ControlCenter);
        let (cc_bg, cc_border, cc_fg) = if cc_active {
            (
                rgb_hex(0xE8, 0xF2, 0xFF, alpha),
                Some(rgb_hex(0x93, 0xBB, 0xFF, alpha)),
                rgb_hex(0x26, 0x6E, 0xFF, alpha),
            )
        } else {
            (
                rgba(1.0, 1.0, 1.0, alpha),
                Some(rgb_hex(0xDC, 0xE1, 0xEA, alpha)),
                rgb_hex(0x1F, 0x23, 0x29, alpha),
            )
        };
        self.draw_light_button(layout.control_center_btn, "控制中心 ▾", cc_bg, cc_border, cc_fg);

        // 7d. Fullscreen / windowed quick-toggle pill.
        let fs_hovered = state.hovered_button == Some(HudButton::FullscreenToggle);
        let (fs_label, fs_bg, fs_border, fs_fg) = if state.fullscreen {
            (
                "窗口",
                if fs_hovered {
                    rgb_hex(0xD6, 0xE6, 0xFF, alpha)
                } else {
                    rgb_hex(0xE8, 0xF2, 0xFF, alpha)
                },
                Some(rgb_hex(0xBD, 0xD4, 0xFA, alpha)),
                rgb_hex(0x26, 0x6E, 0xFF, alpha),
            )
        } else {
            (
                "全屏",
                if fs_hovered {
                    rgb_hex(0xE5, 0xE9, 0xF0, alpha)
                } else {
                    rgba(0.0, 0.0, 0.0, 0.0)
                },
                None,
                rgb_hex(0x1F, 0x23, 0x29, alpha),
            )
        };
        self.draw_light_button(layout.fullscreen_btn, fs_label, fs_bg, fs_border, fs_fg);

        // 7e. Vertical hairline divider separating session controls from window caption controls.
        self.set_color(rgb_hex(0xD8, 0xDD, 0xE6, alpha));
        let sep_rect = D2D_RECT_F {
            left: layout.separator_x,
            top: 9.0,
            right: layout.separator_x + 1.0,
            bottom: (hairline_top - 8.0).max(10.0),
        };
        self.dc.FillRectangle(&sep_rect, &self.brush);

        // 7f. Far-right native vector window controls (`─`, `□`/`❐`, `✕`).
        self.draw_window_control_buttons(&layout, state, hairline_top, alpha);
        if bar_bottom_dip < UU_TOP_BAR_HEIGHT_DIP {
            self.dc.PopAxisAlignedClip();
        }
    }

    unsafe fn draw_window_control_buttons(
        &self,
        layout: &HudLayout,
        state: &HudRenderState,
        bottom_y: f32,
        alpha: f32,
    ) {
        let icon_normal = rgb_hex(0x4E, 0x59, 0x69, alpha);
        let icon_hover = rgb_hex(0x1F, 0x23, 0x29, alpha);
        let hover_bg = rgb_hex(0xE5, 0xE9, 0xF0, alpha);

        // Minimize (`─`)
        if !layout.minimize_btn.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::Minimize);
            let rect = D2D_RECT_F {
                left: layout.minimize_btn.left,
                top: 0.0,
                right: layout.minimize_btn.right,
                bottom: bottom_y,
            };
            if hovered {
                self.set_color(hover_bg);
                self.dc.FillRectangle(&rect, &self.brush);
            }
            let cx = (rect.left + rect.right) * 0.5;
            let cy = (rect.top + rect.bottom) * 0.5;
            self.set_color(if hovered { icon_hover } else { icon_normal });
            self.dc.DrawLine(
                Vector2 { X: cx - 5.0, Y: cy },
                Vector2 { X: cx + 5.0, Y: cy },
                &self.brush,
                1.1,
                None::<&ID2D1StrokeStyle>,
            );
        }

        // Maximize / Restore (`□` / `❐`)
        if !layout.maximize_btn.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::MaximizeRestore);
            let rect = D2D_RECT_F {
                left: layout.maximize_btn.left,
                top: 0.0,
                right: layout.maximize_btn.right,
                bottom: bottom_y,
            };
            if hovered {
                self.set_color(hover_bg);
                self.dc.FillRectangle(&rect, &self.brush);
            }
            let cx = (rect.left + rect.right) * 0.5;
            let cy = (rect.top + rect.bottom) * 0.5;
            self.set_color(if hovered { icon_hover } else { icon_normal });
            if state.maximized {
                // Overlapping double-square Windows 11 Restore glyph (`❐`).
                let front = D2D_RECT_F {
                    left: cx - 4.5,
                    top: cy - 2.5,
                    right: cx + 2.5,
                    bottom: cy + 4.5,
                };
                self.dc
                    .DrawRectangle(&front, &self.brush, 1.1, None::<&ID2D1StrokeStyle>);
                // Top and right peeking edges of the rear square (+2 DIP up-right).
                self.dc.DrawLine(
                    Vector2 {
                        X: cx - 2.5,
                        Y: cy - 2.5,
                    },
                    Vector2 {
                        X: cx - 2.5,
                        Y: cy - 4.5,
                    },
                    &self.brush,
                    1.1,
                    None::<&ID2D1StrokeStyle>,
                );
                self.dc.DrawLine(
                    Vector2 {
                        X: cx - 2.5,
                        Y: cy - 4.5,
                    },
                    Vector2 {
                        X: cx + 4.5,
                        Y: cy - 4.5,
                    },
                    &self.brush,
                    1.1,
                    None::<&ID2D1StrokeStyle>,
                );
                self.dc.DrawLine(
                    Vector2 {
                        X: cx + 4.5,
                        Y: cy - 4.5,
                    },
                    Vector2 {
                        X: cx + 4.5,
                        Y: cy + 2.5,
                    },
                    &self.brush,
                    1.1,
                    None::<&ID2D1StrokeStyle>,
                );
                self.dc.DrawLine(
                    Vector2 {
                        X: cx + 4.5,
                        Y: cy + 2.5,
                    },
                    Vector2 {
                        X: cx + 2.5,
                        Y: cy + 2.5,
                    },
                    &self.brush,
                    1.1,
                    None::<&ID2D1StrokeStyle>,
                );
            } else {
                // Crisp single square Maximize glyph (`□`).
                let sq = D2D_RECT_F {
                    left: cx - 4.5,
                    top: cy - 4.5,
                    right: cx + 4.5,
                    bottom: cy + 4.5,
                };
                self.dc
                    .DrawRectangle(&sq, &self.brush, 1.1, None::<&ID2D1StrokeStyle>);
            }
        }

        // Close / Disconnect (`✕`) with Windows 11 crimson hover (`#E81123`).
        if !layout.disconnect_btn.is_empty() {
            let hovered = state.hovered_button == Some(HudButton::Disconnect);
            let rect = D2D_RECT_F {
                left: layout.disconnect_btn.left,
                top: 0.0,
                right: layout.disconnect_btn.right,
                bottom: bottom_y,
            };
            if hovered {
                self.set_color(rgb_hex(0xE8, 0x11, 0x23, alpha));
                self.dc.FillRectangle(&rect, &self.brush);
            }
            let cx = (rect.left + rect.right) * 0.5;
            let cy = (rect.top + rect.bottom) * 0.5;
            self.set_color(if hovered {
                rgba(1.0, 1.0, 1.0, alpha)
            } else {
                icon_normal
            });
            self.dc.DrawLine(
                Vector2 {
                    X: cx - 4.5,
                    Y: cy - 4.5,
                },
                Vector2 {
                    X: cx + 4.5,
                    Y: cy + 4.5,
                },
                &self.brush,
                1.15,
                None::<&ID2D1StrokeStyle>,
            );
            self.dc.DrawLine(
                Vector2 {
                    X: cx + 4.5,
                    Y: cy - 4.5,
                },
                Vector2 {
                    X: cx - 4.5,
                    Y: cy + 4.5,
                },
                &self.brush,
                1.15,
                None::<&ID2D1StrokeStyle>,
            );
        }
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
            radiusX: 6.0,
            radiusY: 6.0,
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

        let text_utf16: Vec<u16> = label.encode_utf16().collect();
        self.set_color(fg);
        let d2d_rect = rect.to_d2d();
        self.dc.DrawText(
            &text_utf16,
            &self.button_format,
            &d2d_rect,
            &self.brush,
            D2D1_DRAW_TEXT_OPTIONS_CLIP,
            DWRITE_MEASURING_MODE_NATURAL,
        );
    }

    unsafe fn draw_stats_overlay(&self, state: &HudRenderState, dip_w: f32, dip_h: f32) {
        let lines = state.stats_overlay_lines();
        let layout = StatsOverlayLayout::compute(dip_w, dip_h, state.mouse_locked, lines.len());

        // Dark translucent card (`rgba(18, 20, 26, 0.78)`, `6px` radius).
        let card_rr = D2D1_ROUNDED_RECT {
            rect: layout.card.to_d2d(),
            radiusX: 6.0,
            radiusY: 6.0,
        };
        self.set_color(rgba(18.0 / 255.0, 20.0 / 255.0, 26.0 / 255.0, 0.78));
        self.dc.FillRoundedRectangle(&card_rr, &self.brush);

        self.set_color(rgba(1.0, 1.0, 1.0, 0.10));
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
            if is_lock_hint {
                self.set_color(rgba(125.0 / 255.0, 211.0 / 255.0, 252.0 / 255.0, 0.96));
            } else {
                self.set_color(rgba(242.0 / 255.0, 244.0 / 255.0, 248.0 / 255.0, 0.94));
            }
            let text_utf16: Vec<u16> = line.encode_utf16().collect();
            self.dc.DrawText(
                &text_utf16,
                &self.mono_format,
                &row_rect,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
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
        // Also ensure Interface trait stays actively validated.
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
                layout.minimize_btn,
                layout.maximize_btn,
                HudButton::MaximizeRestore,
            ),
            (
                layout.maximize_btn,
                layout.disconnect_btn,
                HudButton::Disconnect,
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
            (96.0, 34),
            (120.0, 43),
            (144.0, 51),
            (168.0, 60),
            (192.0, 68),
            (100.0, 35), // 35.42 px rounds down.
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
