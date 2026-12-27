//! Dedicated Win32 UI thread for the native LinkPulse GPU streaming window.
//!
//! Responsibilities:
//! - Sets `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` and handles live `WM_DPICHANGED`.
//! - Applies dark title bar (`DWMWA_USE_IMMERSIVE_DARK_MODE`).
//! - Implements flicker-free Borderless Fullscreen toggling (preserves DWM DirectFlip).
//! - Owns the `D3d11Renderer` (and its Direct2D 1.1 same-SwapChain HUD) + `Win32InputManager`.
//! - Drives a 60 Hz `WM_TIMER` ONLY while the HUD is visible or animating so static 0 FPS remote
//!   desktops stay completely responsive while collapsed state incurs zero GPU/CPU overhead.
//! - Rebuilds the D3D11 renderer on `DXGI_ERROR_DEVICE_REMOVED/RESET` and publishes the new
//!   device generation so the video decoder automatically requests a fresh IDR keyframe.

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::core::{w, BOOL, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWINDOWATTRIBUTE, DWMWA_USE_IMMERSIVE_DARK_MODE,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, MonitorFromPoint, MonitorFromWindow, ScreenToClient,
    UpdateWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForMonitor, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetCursorPos, GetMessageW, GetWindowLongPtrW, GetWindowLongW, GetWindowPlacement,
    GetWindowRect, KillTimer, LoadCursorW, LoadImageW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SetCursor, SetTimer, SetWindowLongPtrW, SetWindowLongW, SetWindowPlacement,
    SetWindowPos, ShowWindow, TranslateMessage, CS_HREDRAW, CS_OWNDC, CS_VREDRAW, GWLP_USERDATA,
    GWL_EXSTYLE, GWL_STYLE, HCURSOR, HICON, HTCLIENT, IDC_ARROW, IDC_HAND, IMAGE_ICON,
    LR_DEFAULTSIZE, LR_SHARED, MSG, SET_WINDOW_POS_FLAGS, SIZE_MINIMIZED, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, SW_SHOW, WA_INACTIVE,
    WINDOWPLACEMENT, WINDOW_EX_STYLE, WM_ACTIVATE, WM_APP, WM_CLOSE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_INPUT, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_MOVE,
    WM_NCDESTROY, WM_PAINT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_SETFOCUS, WM_SIZE,
    WM_SYSKEYDOWN, WM_SYSKEYUP, WM_TIMER, WM_XBUTTONDOWN, WM_XBUTTONUP, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WS_VISIBLE, XBUTTON1,
};

use crate::geometry::compute_video_viewport;
use crate::sys_windows::d3d11::{
    D3d11Renderer, DecodedVideoFrame, PresentOutcome, SendD3d11Device,
};
use crate::sys_windows::hud_d2d::{HudButton, HudHoverController, HudLayout, HudRenderState};
use crate::sys_windows::input_raw::{
    normalize_wheel_delta, KeyChordAction, Win32InputManager, WM_APP_DRAIN_KEY_HOOK,
    WM_APP_ESCAPE_CHORD, WM_APP_TOGGLE_MOUSE_LOCK,
};
use crate::{
    NativePlayerConfig, NativePlayerError, PlayerControlEvent, PlayerInputEvent,
    MOUSE_BUTTON_LEFT, MOUSE_BUTTON_MIDDLE, MOUSE_BUTTON_RIGHT, MOUSE_BUTTON_X1, MOUSE_BUTTON_X2,
};

/// Custom window messages posted asynchronously from other threads to the Win32 UI thread.
pub const WM_APP_PRESENT: u32 = WM_APP + 1;
pub const WM_APP_TELEMETRY: u32 = WM_APP + 2;
pub const WM_APP_SYNC_STATE: u32 = WM_APP + 3;
pub const WM_APP_CLOSE: u32 = WM_APP + 4;

const HUD_TIMER_ID: usize = 1;
const HUD_TIMER_INTERVAL_MS: u32 = 16; // ~60 Hz HUD animation & static-desktop keepalive
const MOUSE_FLUSH_TIMER_ID: usize = 2;
const MOUSE_SEND_INTERVAL: Duration = Duration::from_millis(8); // Cap absolute mouse traffic to ~125 Hz
const WM_MOUSELEAVE: u32 = 0x02A3;

// Windows 11 DWM refined window chrome attributes (no-op gracefully on Windows 10).
const DWMWA_WINDOW_CORNER_PREFERENCE_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(33);
const DWMWA_BORDER_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(34);
const DWMWA_CAPTION_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(35);
const DWMWA_TEXT_COLOR_ID: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(36);
const DWMWCP_ROUND_VAL: u32 = 2;

static REGISTER_CLASS_ONCE: Once = Once::new();

/// Shared cross-thread state synchronized between `WindowsPlayerInner` and the Win32 UI thread.
pub(crate) struct SharedWindowState {
    pub closed: AtomicBool,
    pub view_only: AtomicBool,
    pub audio_enabled: AtomicBool,
    pub present_pending: AtomicBool,
    pub video_width: AtomicU32,
    pub video_height: AtomicU32,
    pub rtt_ms: AtomicU32,
    pub fps: AtomicU32,
    pub rendered_frames: Arc<AtomicU64>,
    pub device_generation: AtomicU64,
    pub active_device: Mutex<Option<SendD3d11Device>>,
    pub latest_frame: Mutex<Option<DecodedVideoFrame>>,
    pub on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>,
    pub on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync>,
    pub device_name: String,
    window_closed_emitted: AtomicBool,
}

impl SharedWindowState {
    pub(crate) fn new(config: NativePlayerConfig) -> Self {
        Self {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(config.view_only),
            audio_enabled: AtomicBool::new(true),
            present_pending: AtomicBool::new(false),
            video_width: AtomicU32::new(config.width),
            video_height: AtomicU32::new(config.height),
            rtt_ms: AtomicU32::new(0),
            fps: AtomicU32::new(config.fps),
            rendered_frames: Arc::new(AtomicU64::new(0)),
            device_generation: AtomicU64::new(0),
            active_device: Mutex::new(None),
            latest_frame: Mutex::new(None),
            on_input: config.on_input,
            on_control: config.on_control,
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
}

/// Deferred Win32 API actions returned from `WindowRuntime::handle_message` and executed strictly
/// AFTER dropping the `&mut WindowRuntime` borrow in `player_wnd_proc`.
///
/// Prevents re-entrant `&mut WindowRuntime` aliasing UB and Use-After-Free when synchronous Win32
/// APIs (`DestroyWindow`, `SetWindowPos`, `SetWindowLongW`, `SetWindowPlacement`) immediately
/// dispatch nested messages (`WM_SIZE`, `WM_DESTROY`, `WM_NCDESTROY`) back into `player_wnd_proc`.
enum PostAction {
    None,
    DestroyWindow,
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
}

/// UI-thread-only runtime state attached to `HWND` via `GWLP_USERDATA` inside a `RefCell`.
struct WindowRuntime {
    hwnd: HWND,
    shared: Arc<SharedWindowState>,
    renderer: D3d11Renderer,
    input: Win32InputManager,
    hud_hover: HudHoverController,
    hud_state: HudRenderState,
    current_frame: Option<DecodedVideoFrame>,
    client_width: u32,
    client_height: u32,
    dpi: u32,
    fullscreen: bool,
    saved_placement: WINDOWPLACEMENT,
    saved_style: i32,
    saved_ex_style: i32,
    hud_timer_active: bool,
    mouse_flush_timer_active: bool,
    pending_mouse_pos: Option<PlayerInputEvent>,
    last_mouse_sent_at: Instant,
    last_sent_mouse_xy: Option<(i16, i16)>,
    tracking_mouse_leave: bool,
    pointer_in_video: bool,
    pointer_in_hud: bool,
    hud_captured_buttons: u8,
    last_pointer_px: Option<(i32, i32)>,
    focused: bool,
    arrow_cursor: HCURSOR,
    hand_cursor: HCURSOR,
}

impl WindowRuntime {
    fn sync_hud_state_from_shared(&mut self) {
        self.hud_state.rtt_ms = self.shared.rtt_ms.load(Ordering::Acquire);
        self.hud_state.fps = self.shared.fps.load(Ordering::Acquire);
        self.hud_state.video_width = self.shared.video_width.load(Ordering::Acquire);
        self.hud_state.video_height = self.shared.video_height.load(Ordering::Acquire);
        self.hud_state.audio_enabled = self.shared.audio_enabled.load(Ordering::Acquire);
        self.hud_state.view_only = self.shared.view_only.load(Ordering::Acquire);
        self.hud_state.fullscreen = self.fullscreen;
        self.hud_state.mouse_locked = self.input.is_mouse_locked();
        self.hud_state.opacity = self.hud_hover.opacity();
    }

    fn ensure_hud_timer(&mut self) {
        let should_run = self.hud_hover.needs_timer();
        if should_run && !self.hud_timer_active {
            unsafe {
                let _ = SetTimer(
                    Some(self.hwnd),
                    HUD_TIMER_ID,
                    HUD_TIMER_INTERVAL_MS,
                    None,
                );
            }
            self.hud_timer_active = true;
        } else if !should_run && self.hud_timer_active {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), HUD_TIMER_ID);
            }
            self.hud_timer_active = false;
        }
    }

    fn flush_pending_mouse_pos(&mut self) {
        if let Some(ev) = self.pending_mouse_pos.take() {
            if let PlayerInputEvent::MousePosition { x, y, .. } = ev {
                if self.last_sent_mouse_xy != Some((x, y)) {
                    self.last_sent_mouse_xy = Some((x, y));
                    self.last_mouse_sent_at = Instant::now();
                    self.shared.emit_input(ev);
                }
            } else {
                self.last_mouse_sent_at = Instant::now();
                self.shared.emit_input(ev);
            }
        }
        if self.mouse_flush_timer_active {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), MOUSE_FLUSH_TIMER_ID);
            }
            self.mouse_flush_timer_active = false;
        }
    }

    fn queue_or_send_mouse_pos(&mut self, ev: PlayerInputEvent) {
        let xy = match ev {
            PlayerInputEvent::MousePosition { x, y, .. } => Some((x, y)),
            _ => None,
        };
        if xy.is_some() && self.last_sent_mouse_xy == xy && self.pending_mouse_pos.is_none() {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last_mouse_sent_at) >= MOUSE_SEND_INTERVAL {
            self.pending_mouse_pos = None;
            if self.mouse_flush_timer_active {
                unsafe {
                    let _ = KillTimer(Some(self.hwnd), MOUSE_FLUSH_TIMER_ID);
                }
                self.mouse_flush_timer_active = false;
            }
            self.last_sent_mouse_xy = xy;
            self.last_mouse_sent_at = now;
            self.shared.emit_input(ev);
        } else {
            self.pending_mouse_pos = Some(ev);
            if !self.mouse_flush_timer_active {
                unsafe {
                    let _ = SetTimer(Some(self.hwnd), MOUSE_FLUSH_TIMER_ID, 8, None);
                }
                self.mouse_flush_timer_active = true;
            }
        }
    }

    fn render_now(&mut self) {
        if self.client_width == 0 || self.client_height == 0 {
            return;
        }

        // Pull the latest decoded frame (if a newer one arrived) before presenting.
        if let Ok(mut guard) = self.shared.latest_frame.lock() {
            if let Some(new_frame) = guard.take() {
                self.current_frame = Some(new_frame);
            }
        }

        self.sync_hud_state_from_shared();
        let outcome = self
            .renderer
            .render_and_present(self.current_frame.as_ref(), &self.hud_state);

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
    /// `&mut WindowRuntime` is borrowed; the returned `PostAction` executes after the borrow ends.
    fn prepare_toggle_borderless_fullscreen(&mut self) -> PostAction {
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
                    return PostAction::EnterFullscreen {
                        new_style,
                        monitor_rect: mi.rcMonitor,
                    };
                }
                PostAction::None
            } else {
                self.fullscreen = false;
                PostAction::ExitFullscreen {
                    saved_style: self.saved_style,
                    saved_ex_style: self.saved_ex_style,
                    saved_placement: self.saved_placement,
                }
            }
        }
    }

    fn toggle_mouse_lock(&mut self, from_keyboard_chord: bool) {
        if from_keyboard_chord {
            let shared = Arc::clone(&self.shared);
            self.input.release_pressed_keys(|ev| shared.emit_input(ev));
        }
        if self.shared.view_only.load(Ordering::Acquire) {
            return;
        }
        let next = !self.input.is_mouse_locked();
        if next && !self.focused {
            return;
        }
        self.input.set_mouse_lock(next);
        if next {
            // Cancel any pending absolute pointer position so relative capture starts cleanly.
            self.pending_mouse_pos = None;
            if self.mouse_flush_timer_active {
                unsafe {
                    let _ = KillTimer(Some(self.hwnd), MOUSE_FLUSH_TIMER_ID);
                }
                self.mouse_flush_timer_active = false;
            }
            self.hud_hover.on_pointer_leave();
            self.hud_state.hovered_button = None;
            self.pointer_in_hud = false;
        }
        self.hud_hover.nudge_reveal(1.6);
        self.ensure_hud_timer();
        self.apply_client_cursor();
        self.render_now();
    }

    fn handle_escape_chord(&mut self) -> PostAction {
        // Flush KEY_UP for every held modifier/key (Ctrl/Alt/Shift etc.) to the remote host so
        // triggering Ctrl+Alt+Shift+Q never leaves stuck modifiers on the remote desktop.
        let shared = Arc::clone(&self.shared);
        self.input.release_pressed_keys(|ev| shared.emit_input(ev));

        let mut action = PostAction::None;
        if self.input.is_mouse_locked() {
            self.input.set_mouse_lock(false);
        } else if self.fullscreen {
            action = self.prepare_toggle_borderless_fullscreen();
        }
        self.hud_hover.nudge_reveal(2.0);
        self.ensure_hud_timer();
        self.apply_client_cursor();
        if matches!(action, PostAction::None) {
            self.render_now();
        }
        action
    }

    fn handle_hud_button(&mut self, btn: HudButton) -> PostAction {
        match btn {
            HudButton::AudioToggle => {
                let next = !self.shared.audio_enabled.load(Ordering::Acquire);
                self.shared.audio_enabled.store(next, Ordering::Release);
                self.shared.emit_control(PlayerControlEvent::ToggleAudio(next));
                self.render_now();
                PostAction::None
            }
            HudButton::ViewOnlyToggle => {
                let next = !self.shared.view_only.load(Ordering::Acquire);
                self.shared.view_only.store(next, Ordering::Release);
                if next {
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                self.shared
                    .emit_control(PlayerControlEvent::ToggleViewOnly(next));
                self.render_now();
                PostAction::None
            }
            HudButton::MouseLockToggle => {
                self.toggle_mouse_lock(false);
                PostAction::None
            }
            HudButton::SendCtrlAltDel => {
                self.shared.emit_control(PlayerControlEvent::SendCtrlAltDel);
                PostAction::None
            }
            HudButton::FullscreenToggle => self.prepare_toggle_borderless_fullscreen(),
            HudButton::Disconnect => {
                self.shared.emit_control(PlayerControlEvent::Disconnect);
                PostAction::None
            }
        }
    }

    fn sync_hook_state(&mut self) {
        let capture = self.focused
            && !self.shared.closed.load(Ordering::Acquire)
            && !self.shared.view_only.load(Ordering::Acquire);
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

    fn is_pointer_in_visible_hud(&self, px_x: i32, px_y: i32) -> bool {
        if !self.hud_hover.is_visible() {
            return false;
        }
        let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
        HudLayout::compute(dip_w, self.input.is_mouse_locked()).contains_capsule(dip_x, dip_y)
    }

    fn is_pointer_in_video_viewport(&self, px_x: i32, px_y: i32) -> bool {
        if self.client_width == 0 || self.client_height == 0 {
            return false;
        }
        let vw = self.shared.video_width.load(Ordering::Acquire);
        let vh = self.shared.video_height.load(Ordering::Acquire);
        let Some(vp) = compute_video_viewport(
            self.client_width as f64,
            self.client_height as f64,
            vw,
            vh,
        ) else {
            return false;
        };
        let x = px_x as f64;
        let y = px_y as f64;
        x >= vp.x && x <= (vp.x + vp.width) && y >= vp.y && y <= (vp.y + vp.height)
    }

    /// Updates the Win32 client cursor immediately:
    /// hides the local OS cursor over the active remote video canvas (preventing double cursors)
    /// and restores the arrow/hand cursor on the floating HUD, letterbox margins, or view-only mode.
    fn apply_client_cursor(&self) {
        unsafe {
            if self.input.is_mouse_locked() {
                SetCursor(None);
            } else if self.hud_state.hovered_button.is_some() {
                SetCursor(Some(self.hand_cursor));
            } else if self.pointer_in_hud {
                SetCursor(Some(self.arrow_cursor));
            } else if self.pointer_in_video && !self.shared.view_only.load(Ordering::Acquire) {
                SetCursor(None);
            } else {
                SetCursor(Some(self.arrow_cursor));
            }
        }
    }

    fn handle_message(
        &mut self,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> (Option<LRESULT>, PostAction) {
        match msg {
            WM_APP_PRESENT => {
                self.shared.present_pending.store(false, Ordering::Release);
                self.render_now();
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_APP_TELEMETRY => {
                self.sync_hud_state_from_shared();
                if self.hud_hover.is_visible() {
                    self.render_now();
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_APP_SYNC_STATE => {
                if self.shared.view_only.load(Ordering::Acquire) {
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                if self.hud_hover.is_visible() {
                    self.render_now();
                }
                self.apply_client_cursor();
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_APP_CLOSE => {
                self.shared.closed.store(true, Ordering::Release);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                (Some(LRESULT(0)), PostAction::DestroyWindow)
            }

            WM_APP_DRAIN_KEY_HOOK => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let action = match self
                    .input
                    .drain_hook_keys(view_only, |ev| shared.emit_input(ev))
                {
                    KeyChordAction::Escape => self.handle_escape_chord(),
                    KeyChordAction::ToggleMouseLock => {
                        self.toggle_mouse_lock(true);
                        PostAction::None
                    }
                    KeyChordAction::None => PostAction::None,
                };
                (Some(LRESULT(0)), action)
            }

            WM_APP_ESCAPE_CHORD => {
                let action = self.handle_escape_chord();
                (Some(LRESULT(0)), action)
            }

            WM_APP_TOGGLE_MOUSE_LOCK => {
                self.toggle_mouse_lock(true);
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_MOVE => {
                if self.input.is_mouse_locked() {
                    self.input.update_clip_cursor(true);
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_SIZE => {
                if wparam.0 as u32 == SIZE_MINIMIZED {
                    self.client_width = 0;
                    self.client_height = 0;
                    return (Some(LRESULT(0)), PostAction::None);
                }
                let new_w = (lparam.0 & 0xFFFF) as u32;
                let new_h = ((lparam.0 >> 16) & 0xFFFF) as u32;
                self.client_width = new_w;
                self.client_height = new_h;
                if new_w > 0 && new_h > 0 {
                    if let Err(err) = self.renderer.resize(new_w, new_h) {
                        tracing::warn!("D3D11 SwapChain resize failed: {err}");
                    }
                    if self.input.is_mouse_locked() {
                        self.input.update_clip_cursor(true);
                    }
                    self.render_now();
                }
                (Some(LRESULT(0)), PostAction::None)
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
                        PostAction::SetWindowPos {
                            rect: target_rect,
                            flags,
                            render_after: true,
                        },
                    )
                } else {
                    self.render_now();
                    (Some(LRESULT(0)), PostAction::None)
                }
            }

            WM_TIMER => {
                if wparam.0 == HUD_TIMER_ID {
                    let changed = self.hud_hover.step(HUD_TIMER_INTERVAL_MS as f32 / 1000.0);
                    self.ensure_hud_timer();
                    if changed {
                        if let Some((px_x, px_y)) = self.last_pointer_px {
                            let in_hud = self.is_pointer_in_visible_hud(px_x, px_y);
                            if in_hud != self.pointer_in_hud {
                                self.pointer_in_hud = in_hud;
                                if !in_hud {
                                    self.hud_state.hovered_button = None;
                                }
                                self.apply_client_cursor();
                            }
                        }
                        self.render_now();
                    }
                } else if wparam.0 == MOUSE_FLUSH_TIMER_ID {
                    self.flush_pending_mouse_pos();
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_MOUSEMOVE => {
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
                self.last_pointer_px = Some((px_x, px_y));
                let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);

                let locked = self.input.is_mouse_locked();
                let hover_changed = self
                    .hud_hover
                    .on_pointer_move(dip_x, dip_y, dip_w, locked);
                self.ensure_hud_timer();

                let new_hovered_btn = if self.hud_hover.is_visible() {
                    HudLayout::compute(dip_w, locked).hit_test_button(dip_x, dip_y)
                } else {
                    None
                };
                let prev_in_hud = self.pointer_in_hud;
                let prev_in_video = self.pointer_in_video;
                let prev_hovered_btn = self.hud_state.hovered_button;
                self.pointer_in_hud = self.is_pointer_in_visible_hud(px_x, px_y);
                self.pointer_in_video = self.is_pointer_in_video_viewport(px_x, px_y);

                if new_hovered_btn != prev_hovered_btn {
                    self.hud_state.hovered_button = new_hovered_btn;
                    self.render_now();
                } else if hover_changed {
                    self.render_now();
                }

                if self.pointer_in_hud != prev_in_hud
                    || self.pointer_in_video != prev_in_video
                    || self.hud_state.hovered_button != prev_hovered_btn
                {
                    self.apply_client_cursor();
                }

                if !locked
                    && !self.pointer_in_hud
                    && self.client_width > 0
                    && self.client_height > 0
                {
                    let vw = self.shared.video_width.load(Ordering::Acquire);
                    let vh = self.shared.video_height.load(Ordering::Acquire);
                    if let Some(ev) = Win32InputManager::map_absolute_mouse(
                        px_x as f64,
                        px_y as f64,
                        self.client_width as f64,
                        self.client_height as f64,
                        vw,
                        vh,
                    ) {
                        self.queue_or_send_mouse_pos(ev);
                    }
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_MOUSELEAVE => {
                self.tracking_mouse_leave = false;
                self.pointer_in_video = false;
                self.pointer_in_hud = false;
                self.last_pointer_px = None;
                self.hud_hover.on_pointer_leave();
                self.hud_state.hovered_button = None;
                self.ensure_hud_timer();
                self.apply_client_cursor();
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_LBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if self.hud_hover.is_visible() {
                    let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
                    let layout = HudLayout::compute(dip_w, self.input.is_mouse_locked());
                    if let Some(btn) = layout.hit_test_button(dip_x, dip_y) {
                        self.hud_captured_buttons |= 1u8 << MOUSE_BUTTON_LEFT;
                        let action = self.handle_hud_button(btn);
                        return (Some(LRESULT(0)), action);
                    }
                    if layout.contains_capsule(dip_x, dip_y) {
                        self.hud_captured_buttons |= 1u8 << MOUSE_BUTTON_LEFT;
                        return (Some(LRESULT(0)), PostAction::None);
                    }
                }
                if !self.input.is_mouse_locked() {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_LEFT,
                        pressed: true,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_LBUTTONUP => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mask = 1u8 << MOUSE_BUTTON_LEFT;
                let was_hud_down = (self.hud_captured_buttons & mask) != 0;
                self.hud_captured_buttons &= !mask;
                if !was_hud_down
                    && !self.input.is_mouse_locked()
                    && !self.is_pointer_in_visible_hud(px_x, px_y)
                {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_LEFT,
                        pressed: false,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_RBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if self.is_pointer_in_visible_hud(px_x, px_y) {
                    self.hud_captured_buttons |= 1u8 << MOUSE_BUTTON_RIGHT;
                    return (Some(LRESULT(0)), PostAction::None);
                }
                if !self.input.is_mouse_locked() {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_RIGHT,
                        pressed: true,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_RBUTTONUP => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mask = 1u8 << MOUSE_BUTTON_RIGHT;
                let was_hud_down = (self.hud_captured_buttons & mask) != 0;
                self.hud_captured_buttons &= !mask;
                if !was_hud_down
                    && !self.input.is_mouse_locked()
                    && !self.is_pointer_in_visible_hud(px_x, px_y)
                {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_RIGHT,
                        pressed: false,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_MBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if self.is_pointer_in_visible_hud(px_x, px_y) {
                    self.hud_captured_buttons |= 1u8 << MOUSE_BUTTON_MIDDLE;
                    return (Some(LRESULT(0)), PostAction::None);
                }
                if !self.input.is_mouse_locked() {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_MIDDLE,
                        pressed: true,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_MBUTTONUP => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mask = 1u8 << MOUSE_BUTTON_MIDDLE;
                let was_hud_down = (self.hud_captured_buttons & mask) != 0;
                self.hud_captured_buttons &= !mask;
                if !was_hud_down
                    && !self.input.is_mouse_locked()
                    && !self.is_pointer_in_visible_hud(px_x, px_y)
                {
                    self.flush_pending_mouse_pos();
                    self.shared.emit_input(PlayerInputEvent::MouseButton {
                        button: MOUSE_BUTTON_MIDDLE,
                        pressed: false,
                    });
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_XBUTTONDOWN | WM_XBUTTONUP => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                let button = if xbtn == XBUTTON1 {
                    MOUSE_BUTTON_X1
                } else {
                    MOUSE_BUTTON_X2
                };
                let mask = 1u8 << button;
                let pressed = msg == WM_XBUTTONDOWN;
                if pressed {
                    if self.is_pointer_in_visible_hud(px_x, px_y) {
                        self.hud_captured_buttons |= mask;
                        return (Some(LRESULT(1)), PostAction::None);
                    }
                } else {
                    let was_hud_down = (self.hud_captured_buttons & mask) != 0;
                    self.hud_captured_buttons &= !mask;
                    if was_hud_down || self.is_pointer_in_visible_hud(px_x, px_y) {
                        return (Some(LRESULT(1)), PostAction::None);
                    }
                }
                if !self.input.is_mouse_locked() {
                    self.flush_pending_mouse_pos();
                    self.shared
                        .emit_input(PlayerInputEvent::MouseButton { button, pressed });
                }
                (Some(LRESULT(1)), PostAction::None)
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
                    self.flush_pending_mouse_pos();
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: delta,
                            horizontal: 0,
                        });
                    }
                }
                (Some(LRESULT(0)), PostAction::None)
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
                    self.flush_pending_mouse_pos();
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: 0,
                            horizontal: delta,
                        });
                    }
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_INPUT => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let captured = &mut self.hud_captured_buttons;
                self.input
                    .handle_wm_input(lparam, view_only, captured, |ev| shared.emit_input(ev));
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let action = match self.input.handle_wm_key(
                    wparam,
                    lparam,
                    true,
                    view_only,
                    |ev| shared.emit_input(ev),
                ) {
                    KeyChordAction::Escape => self.handle_escape_chord(),
                    KeyChordAction::ToggleMouseLock => {
                        self.toggle_mouse_lock(true);
                        PostAction::None
                    }
                    KeyChordAction::None => PostAction::None,
                };
                (Some(LRESULT(0)), action)
            }

            WM_KEYUP | WM_SYSKEYUP => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let _ = self.input.handle_wm_key(
                    wparam,
                    lparam,
                    false,
                    view_only,
                    |ev| shared.emit_input(ev),
                );
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_SETFOCUS => {
                self.focused = true;
                self.sync_hook_state();
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_KILLFOCUS => {
                self.focused = false;
                self.hud_captured_buttons = 0;
                self.pending_mouse_pos = None;
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_ACTIVATE => {
                let active_state = (wparam.0 & 0xFFFF) as u32;
                if active_state == WA_INACTIVE {
                    self.focused = false;
                    self.hud_captured_buttons = 0;
                    self.pending_mouse_pos = None;
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.focused = true;
                    self.sync_hook_state();
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            WM_SETCURSOR => {
                let hit_test = (lparam.0 & 0xFFFF) as u32;
                if hit_test == HTCLIENT {
                    self.apply_client_cursor();
                    return (Some(LRESULT(1)), PostAction::None);
                }
                (None, PostAction::None)
            }

            WM_CLOSE => {
                self.shared.closed.store(true, Ordering::Release);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.shared.emit_control(PlayerControlEvent::WindowClosed);
                (Some(LRESULT(0)), PostAction::DestroyWindow)
            }

            WM_DESTROY => {
                if self.hud_timer_active {
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), HUD_TIMER_ID);
                    }
                    self.hud_timer_active = false;
                }
                if self.mouse_flush_timer_active {
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), MOUSE_FLUSH_TIMER_ID);
                    }
                    self.mouse_flush_timer_active = false;
                }
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                unsafe {
                    PostQuitMessage(0);
                }
                (Some(LRESULT(0)), PostAction::None)
            }

            _ => (None, PostAction::None),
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

/// Executes a deferred Win32 API action strictly outside any `&mut WindowRuntime` borrow.
unsafe fn execute_post_action(hwnd: HWND, action: PostAction) {
    match action {
        PostAction::None => {}
        PostAction::DestroyWindow => {
            let _ = DestroyWindow(hwnd);
        }
        PostAction::SetWindowPos {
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
                with_runtime(hwnd, |rt| rt.render_now());
            }
        }
        PostAction::EnterFullscreen {
            new_style,
            monitor_rect,
        } => {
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
                if rt.input.is_mouse_locked() {
                    rt.input.update_clip_cursor(true);
                }
                rt.render_now();
            });
        }
        PostAction::ExitFullscreen {
            saved_style,
            saved_ex_style,
            saved_placement,
        } => {
            SetWindowLongW(hwnd, GWL_STYLE, saved_style);
            SetWindowLongW(hwnd, GWL_EXSTYLE, saved_ex_style);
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
                if rt.input.is_mouse_locked() {
                    rt.input.update_clip_cursor(true);
                }
                rt.render_now();
            });
        }
    }
}

unsafe extern "system" fn player_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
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
        with_runtime(hwnd, |rt| rt.render_now());
        return LRESULT(0);
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowRuntime>;
    if !ptr.is_null() {
        if msg == WM_NCDESTROY {
            // Clear GWLP_USERDATA BEFORE freeing WindowRuntime so any subsequent message sees NULL.
            // Because DestroyWindow always runs via PostAction after RefMut is dropped, zero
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

        if let Some((result, action)) = outcome {
            execute_post_action(hwnd, action);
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
                    LR_SHARED | if size_px == 0 { LR_DEFAULTSIZE } else { Default::default() },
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

    // Apply modern Windows 11 DWM chrome: dark mode, rounded corners, refined slate caption & border.
    unsafe {
        let dark = BOOL(1);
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
        // COLORREF is 0x00BBGGRR: caption #14161B, border #282E38, text #EAEFF4.
        let caption_color: u32 = 0x001B_1614;
        let border_color: u32 = 0x0038_2E28;
        let text_color: u32 = 0x00F4_EFEA;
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
    }

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let mut client_rc = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut client_rc) };
    let client_w = (client_rc.right - client_rc.left).max(1) as u32;
    let client_h = (client_rc.bottom - client_rc.top).max(1) as u32;

    let renderer = match D3d11Renderer::new(
        hwnd,
        client_w,
        client_h,
        dpi as f32,
        Arc::clone(&shared.rendered_frames),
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

    let shared_device = renderer.shared_device();
    if let Ok(mut guard) = shared.active_device.lock() {
        *guard = Some(shared_device.clone());
    }

    let hud_state = HudRenderState::new(
        shared.device_name.clone(),
        shared.video_width.load(Ordering::Acquire),
        shared.video_height.load(Ordering::Acquire),
        shared.fps.load(Ordering::Acquire),
        shared.view_only.load(Ordering::Acquire),
    );

    let mut hud_hover = HudHoverController::new();
    hud_hover.nudge_reveal(2.8);

    let mut runtime = WindowRuntime {
        hwnd,
        shared: Arc::clone(&shared),
        renderer,
        input: Win32InputManager::new(hwnd),
        hud_hover,
        hud_state,
        current_frame: None,
        client_width: client_w,
        client_height: client_h,
        dpi,
        fullscreen: false,
        saved_placement: WINDOWPLACEMENT::default(),
        saved_style: 0,
        saved_ex_style: 0,
        hud_timer_active: false,
        mouse_flush_timer_active: false,
        pending_mouse_pos: None,
        last_mouse_sent_at: Instant::now() - MOUSE_SEND_INTERVAL,
        last_sent_mouse_xy: None,
        tracking_mouse_leave: false,
        pointer_in_video: false,
        pointer_in_hud: false,
        hud_captured_buttons: 0,
        last_pointer_px: None,
        focused: false,
        arrow_cursor,
        hand_cursor,
    };
    runtime.ensure_hud_timer();
    let runtime_ptr = Box::into_raw(Box::new(RefCell::new(runtime)));

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, runtime_ptr as isize);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        // Perform initial black-frame present immediately so window shows cleanly.
        let _ = PostMessageW(Some(hwnd), WM_APP_PRESENT, WPARAM(0), LPARAM(0));
    }

    let _ = ready_tx.send(Ok((hwnd.0 as isize, shared_device)));

    // Standard Win32 UI message loop.
    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Computes centered outer window geometry `(x, y, width, height)` fitting ~84% of `work_rc`
/// while preserving video aspect ratio and adjusting non-client frame size for `monitor_dpi`.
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
    let init_client_w = (safe_vw * fit_scale).round().max(640.0) as i32;
    let init_client_h = (safe_vh * fit_scale).round().max(360.0) as i32;

    let mut win_rect = RECT {
        left: 0,
        top: 0,
        right: init_client_w,
        bottom: init_client_h,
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
    let outer_w = (win_rect.right - win_rect.left)
        .min(work_rc.right - work_rc.left)
        .max(640);
    let outer_h = (win_rect.bottom - win_rect.top)
        .min(work_rc.bottom - work_rc.top)
        .max(360);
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
    (
        (vw * scale).round().max(640.0) as u32,
        (vh * scale).round().max(360.0) as u32,
    )
}

/// Posts a non-blocking window message to the Win32 UI thread.
pub(crate) fn post_ui_message(hwnd_raw: isize, msg: u32) {
    if hwnd_raw != 0 {
        unsafe {
            let _ = PostMessageW(
                Some(HWND(hwnd_raw as *mut c_void)),
                msg,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
}
