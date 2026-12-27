//! Direct2D 1.1 + DirectWrite native HUD capsule drawn directly onto the D3D11 SwapChain
//! backbuffer.
//!
//! Architectural invariants:
//! - NEVER creates a `WS_EX_LAYERED` child/floating window (which breaks DWM DirectFlip /
//!   Independent Flip and adds compositor latency).
//! - NEVER uses WebView2.
//! - Zero draw overhead when collapsed (`opacity <= 0.001` returns before `BeginDraw`).
//! - Driven by `WM_TIMER` (~60 Hz while visible/animating) so hover expand/collapse remains
//!   responsive even when the remote desktop stream is completely static (0 FPS).

use std::mem::ManuallyDrop;

use windows::core::{w, Interface};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Bitmap1, ID2D1Device, ID2D1DeviceContext, ID2D1Factory1, ID2D1Image,
    ID2D1SolidColorBrush, ID2D1StrokeStyle, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
    D2D1_BITMAP_OPTIONS_CANNOT_DRAW, D2D1_BITMAP_OPTIONS_TARGET, D2D1_BITMAP_PROPERTIES1,
    D2D1_DEVICE_CONTEXT_OPTIONS_NONE, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteFontCollection, IDWriteTextFormat,
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT_MEDIUM, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL,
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

/// Top-edge hover trigger band height in DIPs when the HUD pill is collapsed.
pub const HUD_TRIGGER_ZONE_DIP: f32 = 14.0;

/// Expanded hover keep-open band height in DIPs.
pub const HUD_KEEP_OPEN_ZONE_DIP: f32 = 76.0;

/// Interactive buttons inside the floating Direct2D capsule HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudButton {
    AudioToggle,
    ViewOnlyToggle,
    MouseLockToggle,
    SendCtrlAltDel,
    FullscreenToggle,
    Disconnect,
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
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.left && x <= self.right && y >= self.top && y <= self.bottom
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

/// Snapshot of runtime state rendered by the native capsule HUD.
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
    pub mouse_locked: bool,
    pub opacity: f32,
    pub hovered_button: Option<HudButton>,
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
            mouse_locked: false,
            opacity: 0.0,
            hovered_button: None,
        }
    }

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
}

/// Pure DIP geometry of the capsule HUD and its buttons (shared between rendering & hit-testing).
#[derive(Debug, Clone, Copy)]
pub struct HudLayout {
    pub capsule: HudRect,
    pub dot_center_x: f32,
    pub dot_center_y: f32,
    pub telemetry_rect: HudRect,
    pub separator_x: f32,
    pub audio_btn: HudRect,
    pub view_only_btn: HudRect,
    pub mouse_lock_btn: HudRect,
    pub cad_btn: HudRect,
    pub fullscreen_btn: HudRect,
    pub disconnect_btn: HudRect,
}

impl HudLayout {
    /// Computes centered top-edge capsule layout in DIPs for a viewport of width `dip_width`.
    pub fn compute(dip_width: f32, mouse_locked: bool) -> Self {
        const PILL_HEIGHT: f32 = 40.0;
        const PILL_TOP: f32 = 12.0;
        const PAD_X: f32 = 14.0;
        const BTN_HEIGHT: f32 = 28.0;
        const BTN_GAP: f32 = 6.0;

        let telemetry_w: f32 = if mouse_locked { 324.0 } else { 196.0 };
        let audio_w: f32 = 64.0;
        let view_only_w: f32 = 70.0;
        let mouse_lock_w: f32 = 64.0;
        let cad_w: f32 = 96.0;
        let fullscreen_w: f32 = 54.0;
        let disconnect_w: f32 = 58.0;

        let total_w = PAD_X
            + 8.0 // status dot
            + 8.0 // dot gap
            + telemetry_w
            + 10.0 // pre-sep
            + 1.0  // separator
            + 10.0 // post-sep
            + audio_w
            + BTN_GAP
            + view_only_w
            + BTN_GAP
            + mouse_lock_w
            + BTN_GAP
            + cad_w
            + BTN_GAP
            + fullscreen_w
            + BTN_GAP
            + disconnect_w
            + PAD_X;

        let left = ((dip_width - total_w) * 0.5).max(8.0);
        let top = PILL_TOP;
        let right = left + total_w;
        let bottom = top + PILL_HEIGHT;

        let btn_top = top + (PILL_HEIGHT - BTN_HEIGHT) * 0.5;
        let btn_bottom = btn_top + BTN_HEIGHT;

        let dot_center_x = left + PAD_X + 4.0;
        let dot_center_y = top + PILL_HEIGHT * 0.5;

        let tel_left = dot_center_x + 12.0;
        let tel_right = tel_left + telemetry_w;
        let separator_x = tel_right + 10.0;

        let mut cursor_x = separator_x + 11.0;
        let audio_btn = HudRect::new(cursor_x, btn_top, cursor_x + audio_w, btn_bottom);
        cursor_x += audio_w + BTN_GAP;

        let view_only_btn = HudRect::new(cursor_x, btn_top, cursor_x + view_only_w, btn_bottom);
        cursor_x += view_only_w + BTN_GAP;

        let mouse_lock_btn = HudRect::new(cursor_x, btn_top, cursor_x + mouse_lock_w, btn_bottom);
        cursor_x += mouse_lock_w + BTN_GAP;

        let cad_btn = HudRect::new(cursor_x, btn_top, cursor_x + cad_w, btn_bottom);
        cursor_x += cad_w + BTN_GAP;

        let fullscreen_btn = HudRect::new(cursor_x, btn_top, cursor_x + fullscreen_w, btn_bottom);
        cursor_x += fullscreen_w + BTN_GAP;

        let disconnect_btn = HudRect::new(cursor_x, btn_top, cursor_x + disconnect_w, btn_bottom);

        Self {
            capsule: HudRect::new(left, top, right, bottom),
            dot_center_x,
            dot_center_y,
            telemetry_rect: HudRect::new(tel_left, top, tel_right, bottom),
            separator_x,
            audio_btn,
            view_only_btn,
            mouse_lock_btn,
            cad_btn,
            fullscreen_btn,
            disconnect_btn,
        }
    }

    /// Hit-tests a pointer coordinate `(dip_x, dip_y)` against HUD buttons.
    pub fn hit_test_button(&self, dip_x: f32, dip_y: f32) -> Option<HudButton> {
        if self.disconnect_btn.contains(dip_x, dip_y) {
            Some(HudButton::Disconnect)
        } else if self.audio_btn.contains(dip_x, dip_y) {
            Some(HudButton::AudioToggle)
        } else if self.view_only_btn.contains(dip_x, dip_y) {
            Some(HudButton::ViewOnlyToggle)
        } else if self.mouse_lock_btn.contains(dip_x, dip_y) {
            Some(HudButton::MouseLockToggle)
        } else if self.cad_btn.contains(dip_x, dip_y) {
            Some(HudButton::SendCtrlAltDel)
        } else if self.fullscreen_btn.contains(dip_x, dip_y) {
            Some(HudButton::FullscreenToggle)
        } else {
            None
        }
    }

    /// Returns `true` if `(dip_x, dip_y)` lies inside the capsule pill.
    pub fn contains_capsule(&self, dip_x: f32, dip_y: f32) -> bool {
        self.capsule.contains(dip_x, dip_y)
    }
}

/// Manages top-edge hover expansion, dwell delay, and smooth opacity animation.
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

    /// Forces the HUD briefly visible (e.g., after an escape chord or state change).
    pub fn nudge_reveal(&mut self, dwell_secs: f32) {
        self.expanded = true;
        self.dwell_remaining_secs = self.dwell_remaining_secs.max(dwell_secs);
    }

    /// Updates hover state from a client pointer coordinate in DIPs.
    /// Returns `true` if visibility/animation state changed and requires a repaint/timer.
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

        let layout = HudLayout::compute(dip_width, false);
        let in_capsule_band = dip_x >= (layout.capsule.left - 24.0)
            && dip_x <= (layout.capsule.right + 24.0)
            && dip_y >= 0.0
            && dip_y <= HUD_KEEP_OPEN_ZONE_DIP;

        let was_expanded = self.expanded;
        if self.expanded {
            if in_capsule_band {
                self.pointer_inside_zone = true;
                self.dwell_remaining_secs = 0.35;
            } else {
                self.pointer_inside_zone = false;
            }
        } else if dip_y >= 0.0
            && dip_y <= HUD_TRIGGER_ZONE_DIP
            && dip_x >= (layout.capsule.left - 32.0)
            && dip_x <= (layout.capsule.right + 32.0)
        {
            self.expanded = true;
            self.pointer_inside_zone = true;
            self.dwell_remaining_secs = 0.35;
        }

        // Only signal a state change when expansion toggles; continuous fade animation is driven
        // by the 60 Hz WM_TIMER so high-rate WM_MOUSEMOVE never triggers redundant D3D11 presents.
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
    telemetry_format: IDWriteTextFormat,
    button_format: IDWriteTextFormat,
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

            let telemetry_format = create_text_format(
                &dwrite_factory,
                12.0,
                DWRITE_FONT_WEIGHT_MEDIUM,
                DWRITE_TEXT_ALIGNMENT_LEADING,
            )?;
            let button_format = create_text_format(
                &dwrite_factory,
                12.0,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_TEXT_ALIGNMENT_CENTER,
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
                telemetry_format,
                button_format,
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

    /// Draws the floating obsidian `#12141A` capsule HUD directly onto the SwapChain backbuffer.
    /// Zero draw cost when `state.opacity <= 0.001`.
    pub(crate) fn draw(&self, state: &HudRenderState, client_w_px: u32, dpi: f32) {
        if state.opacity <= 0.001 || self.target_bitmap.is_none() || client_w_px == 0 {
            return;
        }

        let alpha = state.opacity.clamp(0.0, 1.0);
        let safe_dpi = dpi.max(96.0);
        let dip_w = client_w_px as f32 * 96.0 / safe_dpi;
        let layout = HudLayout::compute(dip_w, state.mouse_locked);

        unsafe {
            self.dc.SetDpi(safe_dpi, safe_dpi);
            self.dc.BeginDraw();

            // 1. High-contrast obsidian capsule background (#12141A @ 95% alpha) for crisp
            //    legibility even over bright white webpages.
            let capsule_rr = D2D1_ROUNDED_RECT {
                rect: layout.capsule.to_d2d(),
                radiusX: 20.0,
                radiusY: 20.0,
            };
            self.set_color(rgba(18.0 / 255.0, 20.0 / 255.0, 26.0 / 255.0, 0.95 * alpha));
            self.dc.FillRoundedRectangle(&capsule_rr, &self.brush);

            // Crisp 1px specular border
            self.set_color(rgba(1.0, 1.0, 1.0, 0.22 * alpha));
            self.dc
                .DrawRoundedRectangle(&capsule_rr, &self.brush, 1.0, None::<&ID2D1StrokeStyle>);

            // 2. Live status dot (green #34C759 when interactive, blue #0A84FF in view-only)
            let dot_r = 4.0;
            let dot_rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: layout.dot_center_x - dot_r,
                    top: layout.dot_center_y - dot_r,
                    right: layout.dot_center_x + dot_r,
                    bottom: layout.dot_center_y + dot_r,
                },
                radiusX: dot_r,
                radiusY: dot_r,
            };
            if state.view_only {
                self.set_color(rgba(10.0 / 255.0, 132.0 / 255.0, 1.0, alpha));
            } else {
                self.set_color(rgba(52.0 / 255.0, 199.0 / 255.0, 89.0 / 255.0, alpha));
            }
            self.dc.FillRoundedRectangle(&dot_rr, &self.brush);

            // 3. Telemetry readout text
            let telemetry_utf16: Vec<u16> = state.telemetry_text().encode_utf16().collect();
            self.set_color(rgba(242.0 / 255.0, 242.0 / 255.0, 247.0 / 255.0, 0.94 * alpha));
            let tel_d2d = layout.telemetry_rect.to_d2d();
            self.dc.DrawText(
                &telemetry_utf16,
                &self.telemetry_format,
                &tel_d2d,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );

            // 4. Vertical hairline separator
            let sep_rect = D2D_RECT_F {
                left: layout.separator_x,
                top: layout.capsule.top + 10.0,
                right: layout.separator_x + 1.0,
                bottom: layout.capsule.bottom - 10.0,
            };
            self.set_color(rgba(1.0, 1.0, 1.0, 0.16 * alpha));
            self.dc.FillRectangle(&sep_rect, &self.brush);

            // 5. Action buttons
            let audio_label = if state.audio_enabled { "音频开" } else { "已静音" };
            self.draw_pill_button(
                layout.audio_btn,
                audio_label,
                state.hovered_button == Some(HudButton::AudioToggle),
                !state.audio_enabled,
                false,
                alpha,
            );

            let view_label = if state.view_only { "仅观看" } else { "操控中" };
            self.draw_pill_button(
                layout.view_only_btn,
                view_label,
                state.hovered_button == Some(HudButton::ViewOnlyToggle),
                state.view_only,
                false,
                alpha,
            );

            let lock_label = if state.mouse_locked { "已锁定" } else { "锁鼠标" };
            self.draw_pill_button(
                layout.mouse_lock_btn,
                lock_label,
                state.hovered_button == Some(HudButton::MouseLockToggle),
                state.mouse_locked,
                false,
                alpha,
            );

            self.draw_pill_button(
                layout.cad_btn,
                "Ctrl+Alt+Del",
                state.hovered_button == Some(HudButton::SendCtrlAltDel),
                false,
                false,
                alpha,
            );

            let fs_label = if state.fullscreen { "窗口" } else { "全屏" };
            self.draw_pill_button(
                layout.fullscreen_btn,
                fs_label,
                state.hovered_button == Some(HudButton::FullscreenToggle),
                state.fullscreen,
                false,
                alpha,
            );

            self.draw_pill_button(
                layout.disconnect_btn,
                "断开",
                state.hovered_button == Some(HudButton::Disconnect),
                false,
                true,
                alpha,
            );

            let _ = self.dc.EndDraw(None, None);
        }
    }

    unsafe fn draw_pill_button(
        &self,
        rect: HudRect,
        label: &str,
        hovered: bool,
        active: bool,
        destructive: bool,
        alpha: f32,
    ) {
        let rr = D2D1_ROUNDED_RECT {
            rect: rect.to_d2d(),
            radiusX: 14.0,
            radiusY: 14.0,
        };

        let bg = if destructive {
            if hovered {
                rgba(1.0, 69.0 / 255.0, 58.0 / 255.0, 0.96 * alpha)
            } else {
                rgba(1.0, 59.0 / 255.0, 48.0 / 255.0, 0.88 * alpha)
            }
        } else if active {
            if hovered {
                rgba(30.0 / 255.0, 148.0 / 255.0, 1.0, 0.94 * alpha)
            } else {
                rgba(10.0 / 255.0, 132.0 / 255.0, 1.0, 0.85 * alpha)
            }
        } else if hovered {
            rgba(1.0, 1.0, 1.0, 0.26 * alpha)
        } else {
            rgba(1.0, 1.0, 1.0, 0.14 * alpha)
        };

        self.set_color(bg);
        self.dc.FillRoundedRectangle(&rr, &self.brush);

        let text_utf16: Vec<u16> = label.encode_utf16().collect();
        self.set_color(rgba(1.0, 1.0, 1.0, 0.96 * alpha));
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

    #[inline]
    unsafe fn set_color(&self, color: D2D1_COLOR_F) {
        self.brush.SetColor(&color);
    }
}

unsafe fn create_text_format(
    factory: &IDWriteFactory,
    size_dip: f32,
    weight: windows::Win32::Graphics::DirectWrite::DWRITE_FONT_WEIGHT,
    alignment: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
) -> Result<IDWriteTextFormat, NativePlayerError> {
    let fmt = factory
        .CreateTextFormat(
            w!("Segoe UI"),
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

/// Headless verification that Direct2D 1.1 factory and DirectWrite text format initialize cleanly.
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
        let _fmt = create_text_format(
            &dwrite,
            12.0,
            DWRITE_FONT_WEIGHT_MEDIUM,
            DWRITE_TEXT_ALIGNMENT_CENTER,
        )?;
        // Also ensure Interface trait stays actively validated.
        let _ = _d2d_factory.as_raw();
        Ok(())
    }
}
