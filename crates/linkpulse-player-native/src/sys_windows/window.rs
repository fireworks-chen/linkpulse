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

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, Once};
use std::thread::{self, JoinHandle};

use windows::core::{w, BOOL, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromWindow, ScreenToClient, UpdateWindow, MONITORINFO,
    MONITOR_DEFAULTTONEAREST,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos,
    GetMessageW, GetWindowLongPtrW, GetWindowLongW, GetWindowPlacement, KillTimer, LoadCursorW,
    PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassExW, SetCursor, SetTimer,
    SetWindowLongPtrW, SetWindowLongW, SetWindowPlacement, SetWindowPos, ShowWindow,
    TranslateMessage, CS_HREDRAW, CS_OWNDC, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, GWL_EXSTYLE,
    GWL_STYLE, HCURSOR, HTCLIENT, IDC_ARROW, IDC_HAND, MSG, PM_NOREMOVE, PM_REMOVE, SIZE_MINIMIZED,
    SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, SW_SHOW,
    WA_INACTIVE, WINDOWPLACEMENT, WINDOW_EX_STYLE, WM_ACTIVATE, WM_APP, WM_CAPTURECHANGED,
    WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_INPUT, WM_KEYDOWN, WM_KEYFIRST,
    WM_KEYLAST, WM_KEYUP, WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP,
    WM_MOUSEFIRST, WM_MOUSEHWHEEL, WM_MOUSELAST, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCDESTROY,
    WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_SETFOCUS, WM_SIZE, WM_SYSKEYDOWN,
    WM_SYSKEYUP, WM_TIMER, WM_XBUTTONDOWN, WM_XBUTTONUP, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
    WS_POPUP, WS_VISIBLE, XBUTTON1,
};

use crate::geometry::map_view_point_to_video;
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
const WM_MOUSELEAVE: u32 = 0x02A3;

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
            swallow_next_lbutton_up: false,
        }
    }

    /// Marks that `WM_LBUTTONDOWN` hit the visible HUD so its matching `WM_LBUTTONUP` is consumed
    /// locally rather than leaking an orphan mouse-up event to the remote host.
    pub(crate) fn mark_hud_lbutton_down(&mut self) {
        self.swallow_next_lbutton_up = true;
    }

    /// Consumes any pending HUD `WM_LBUTTONUP` suppression.
    pub(crate) fn take_swallow_hud_lbutton_up(&mut self) -> bool {
        if self.swallow_next_lbutton_up {
            self.swallow_next_lbutton_up = false;
            true
        } else {
            false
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
        let need_capture = !self.captured;
        if need_capture {
            self.captured = true;
        }
        (true, need_capture)
    }

    /// Handles a button release in absolute mode.
    /// Returns `(forward_to_remote, should_call_release_capture)`:
    /// - Left-button releases matching a HUD click are consumed locally (`forward = false`).
    /// - All other releases pass through (including over black bars) so remote buttons never stick.
    /// - Releases Win32 capture once all tracked buttons are up.
    pub(crate) fn on_button_up(&mut self, button: u8) -> (bool, bool) {
        if button == MOUSE_BUTTON_LEFT && self.take_swallow_hud_lbutton_up() {
            let release_cap = self.captured && self.pressed_mask == 0;
            if release_cap {
                self.captured = false;
            }
            return (false, release_cap);
        }
        let bit = Self::button_bit(button);
        self.pressed_mask &= !bit;
        let release_cap = self.captured && self.pressed_mask == 0;
        if release_cap {
            self.captured = false;
        }
        (true, release_cap)
    }

    /// Clears capture state and returns `MouseButton { pressed: false }` events for every button
    /// still held (used on `WM_KILLFOCUS`, `WM_CAPTURECHANGED`, view-only switch, mouse lock, close).
    /// Also returns whether the caller should invoke Win32 `ReleaseCapture()`.
    pub(crate) fn release_all(&mut self) -> (Vec<PlayerInputEvent>, bool) {
        let was_captured = self.captured;
        self.captured = false;
        self.swallow_next_lbutton_up = false;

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

/// UI-thread-only runtime state attached to `HWND` via `GWLP_USERDATA`.
struct WindowRuntime {
    hwnd: HWND,
    shared: Arc<SharedWindowState>,
    renderer: D3d11Renderer,
    input: Win32InputManager,
    mouse_state: AbsoluteMouseState,
    hud_hover: HudHoverController,
    hud_state: HudRenderState,
    hud_dirty: bool,
    current_frame: Option<DecodedVideoFrame>,
    client_width: u32,
    client_height: u32,
    dpi: u32,
    fullscreen: bool,
    saved_placement: WINDOWPLACEMENT,
    saved_style: i32,
    saved_ex_style: i32,
    hud_timer_active: bool,
    tracking_mouse_leave: bool,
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
            // Drop any frame tied to the lost D3D11 device before rebuilding.
            self.current_frame = None;
            if let Ok(mut guard) = self.shared.latest_frame.lock() {
                *guard = None;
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

    fn toggle_borderless_fullscreen(&mut self) {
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
                    let new_style =
                        (self.saved_style as u32 & !WS_OVERLAPPEDWINDOW.0) | WS_POPUP.0 | WS_VISIBLE.0;
                    SetWindowLongW(self.hwnd, GWL_STYLE, new_style as i32);
                    let r = mi.rcMonitor;
                    let _ = SetWindowPos(
                        self.hwnd,
                        None,
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                    );
                    self.fullscreen = true;
                }
            } else {
                SetWindowLongW(self.hwnd, GWL_STYLE, self.saved_style);
                SetWindowLongW(self.hwnd, GWL_EXSTYLE, self.saved_ex_style);
                let _ = SetWindowPlacement(self.hwnd, &self.saved_placement);
                let _ = SetWindowPos(
                    self.hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                );
                self.fullscreen = false;
            }
        }

        if self.input.is_mouse_locked() {
            self.input.update_clip_cursor(true);
        }
        self.sync_hook_state();
        self.apply_cursor_for_current_pos();
        self.render_now(true);
    }

    fn release_mouse_capture_and_buttons(&mut self, call_release_capture: bool) {
        let (released_events, was_captured) = self.mouse_state.release_all();
        if call_release_capture && was_captured {
            unsafe {
                let _ = ReleaseCapture();
            }
        }
        for ev in released_events {
            (self.shared.on_input)(ev);
        }
    }

    fn handle_escape_chord(&mut self) {
        if self.input.is_mouse_locked() {
            self.input.set_mouse_lock(false);
            self.sync_hook_state();
        } else if self.fullscreen {
            self.toggle_borderless_fullscreen();
        }
        self.hud_hover.nudge_reveal(2.0);
        self.ensure_hud_timer();
        self.apply_cursor_for_current_pos();
        self.mark_hud_dirty_and_schedule();
    }

    fn handle_toggle_mouse_lock(&mut self) {
        let currently_locked = self.input.is_mouse_locked();
        if !currently_locked && self.shared.view_only.load(Ordering::Acquire) {
            return;
        }
        self.release_mouse_capture_and_buttons(true);
        self.input.set_mouse_lock(!currently_locked);
        self.sync_hook_state();
        self.hud_hover.nudge_reveal(2.0);
        self.ensure_hud_timer();
        self.apply_cursor_for_current_pos();
        self.mark_hud_dirty_and_schedule();
    }

    fn dispatch_chord_action(&mut self, action: KeyChordAction) {
        match action {
            KeyChordAction::None => {}
            KeyChordAction::Escape => self.handle_escape_chord(),
            KeyChordAction::ToggleMouseLock => self.handle_toggle_mouse_lock(),
        }
    }

    fn handle_hud_button(&mut self, btn: HudButton) {
        match btn {
            HudButton::AudioToggle => {
                let next = !self.shared.audio_enabled.load(Ordering::Acquire);
                self.shared.audio_enabled.store(next, Ordering::Release);
                self.shared.emit_control(PlayerControlEvent::ToggleAudio(next));
                self.mark_hud_dirty_and_schedule();
            }
            HudButton::ViewOnlyToggle => {
                let next = !self.shared.view_only.load(Ordering::Acquire);
                self.shared.view_only.store(next, Ordering::Release);
                if next {
                    self.release_mouse_capture_and_buttons(true);
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                self.shared
                    .emit_control(PlayerControlEvent::ToggleViewOnly(next));
                self.apply_cursor_for_current_pos();
                self.mark_hud_dirty_and_schedule();
            }
            HudButton::SendCtrlAltDel => {
                self.shared.emit_control(PlayerControlEvent::SendCtrlAltDel);
            }
            HudButton::FullscreenToggle => {
                self.toggle_borderless_fullscreen();
            }
            HudButton::Disconnect => {
                self.shared.emit_control(PlayerControlEvent::Disconnect);
            }
        }
    }

    fn sync_hook_state(&mut self) {
        let capture = should_install_keyboard_hook(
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

    fn is_pointer_in_visible_hud(&self, px_x: i32, px_y: i32) -> bool {
        if !self.hud_hover.is_visible() {
            return false;
        }
        let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
        HudLayout::compute(dip_w, self.input.is_mouse_locked()).contains_capsule(dip_x, dip_y)
    }

    fn is_point_inside_video(&self, px_x: i32, px_y: i32) -> bool {
        if self.client_width == 0 || self.client_height == 0 {
            return false;
        }
        let vw = self.shared.video_width.load(Ordering::Acquire);
        let vh = self.shared.video_height.load(Ordering::Acquire);
        map_view_point_to_video(
            px_x as f64,
            px_y as f64,
            self.client_width as f64,
            self.client_height as f64,
            vw,
            vh,
        )
        .is_some_and(|pt| pt.inside_video)
    }

    fn apply_cursor_for_point(&self, px_x: i32, px_y: i32) {
        let in_client = px_x >= 0
            && px_y >= 0
            && (px_x as u32) < self.client_width
            && (px_y as u32) < self.client_height;
        let in_visible_hud = in_client && self.is_pointer_in_visible_hud(px_x, px_y);
        let inside_video = in_client && self.is_point_inside_video(px_x, px_y);
        let desired = compute_desired_cursor(
            self.input.is_mouse_locked(),
            self.shared.view_only.load(Ordering::Acquire),
            self.focused,
            in_client,
            self.hud_state.hovered_button.is_some(),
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
        let ok = unsafe { GetCursorPos(&mut pt).is_ok() && ScreenToClient(self.hwnd, &mut pt).as_bool() };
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

    fn handle_abs_button_down(&mut self, button: u8, px_x: i32, px_y: i32) {
        if self.input.is_mouse_locked() || self.is_pointer_in_visible_hud(px_x, px_y) {
            return;
        }
        let view_only = self.shared.view_only.load(Ordering::Acquire);
        let inside_video = self.is_point_inside_video(px_x, px_y);
        let (forward, should_capture) =
            self.mouse_state.on_button_down(button, inside_video, view_only);
        if should_capture {
            unsafe {
                let _ = SetCapture(self.hwnd);
            }
        }
        if forward {
            self.shared.emit_input(PlayerInputEvent::MouseButton {
                button,
                pressed: true,
            });
        }
    }

    fn handle_abs_button_up(&mut self, button: u8) {
        if self.input.is_mouse_locked() {
            return;
        }
        let (forward, should_release) = self.mouse_state.on_button_up(button);
        if should_release {
            unsafe {
                let _ = ReleaseCapture();
            }
        }
        if forward {
            self.shared.emit_input(PlayerInputEvent::MouseButton {
                button,
                pressed: false,
            });
        }
    }

    fn handle_message(&mut self, msg: u32, wparam: WPARAM, mut lparam: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_ERASEBKGND => Some(LRESULT(1)),

            WM_APP_PRESENT => {
                // Clear coalescing flag BEFORE reading `latest_frame` so any frame arriving
                // concurrently either gets picked up now or schedules another WM_APP_PRESENT.
                self.shared.present_pending.store(false, Ordering::Release);
                self.render_now(false);
                Some(LRESULT(0))
            }

            WM_APP_TELEMETRY => {
                self.sync_hud_state_from_shared();
                if self.hud_hover.is_visible() {
                    self.mark_hud_dirty_and_schedule();
                }
                Some(LRESULT(0))
            }

            WM_APP_SYNC_STATE => {
                if self.shared.view_only.load(Ordering::Acquire) {
                    self.release_mouse_capture_and_buttons(true);
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.sync_hook_state();
                }
                self.apply_cursor_for_current_pos();
                if self.hud_hover.is_visible() {
                    self.mark_hud_dirty_and_schedule();
                }
                Some(LRESULT(0))
            }

            WM_APP_CLOSE => {
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
                Some(LRESULT(0))
            }

            WM_APP_DRAIN_KEY_HOOK => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let action = self
                    .input
                    .drain_hook_keys(view_only, |ev| shared.emit_input(ev));
                self.dispatch_chord_action(action);
                Some(LRESULT(0))
            }

            WM_APP_ESCAPE_CHORD => {
                let shared = Arc::clone(&self.shared);
                self.input
                    .on_hook_chord_triggered(KeyChordAction::Escape, |ev| shared.emit_input(ev));
                self.handle_escape_chord();
                Some(LRESULT(0))
            }

            WM_APP_TOGGLE_MOUSE_LOCK => {
                let shared = Arc::clone(&self.shared);
                self.input
                    .on_hook_chord_triggered(KeyChordAction::ToggleMouseLock, |ev| {
                        shared.emit_input(ev)
                    });
                self.handle_toggle_mouse_lock();
                Some(LRESULT(0))
            }

            WM_SIZE => {
                if wparam.0 as u32 == SIZE_MINIMIZED {
                    self.client_width = 0;
                    self.client_height = 0;
                    return Some(LRESULT(0));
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
                    self.render_now(true);
                }
                Some(LRESULT(0))
            }

            WM_DPICHANGED => {
                let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as u32;
                if new_dpi >= 96 {
                    self.dpi = new_dpi;
                    self.renderer.set_dpi(new_dpi as f32);
                }
                if lparam.0 != 0 {
                    let suggested = unsafe { *(lparam.0 as *const RECT) };
                    unsafe {
                        let _ = SetWindowPos(
                            self.hwnd,
                            None,
                            suggested.left,
                            suggested.top,
                            suggested.right - suggested.left,
                            suggested.bottom - suggested.top,
                            SWP_NOZORDER | SWP_NOOWNERZORDER,
                        );
                    }
                }
                self.render_now(true);
                Some(LRESULT(0))
            }

            WM_TIMER => {
                if wparam.0 == HUD_TIMER_ID {
                    let was_visible = self.hud_hover.is_visible();
                    let changed = self.hud_hover.step(HUD_TIMER_INTERVAL_MS as f32 / 1000.0);
                    self.ensure_hud_timer();
                    let now_visible = self.hud_hover.is_visible();
                    if was_visible != now_visible {
                        if !now_visible {
                            self.hud_state.hovered_button = None;
                        }
                        self.apply_cursor_for_current_pos();
                    }
                    if changed || self.hud_dirty {
                        self.mark_hud_dirty_and_schedule();
                    }
                }
                Some(LRESULT(0))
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
                if new_hovered_btn != self.hud_state.hovered_button {
                    self.hud_state.hovered_button = new_hovered_btn;
                    self.apply_cursor_for_point(px_x, px_y);
                    self.mark_hud_dirty_and_schedule();
                } else if hover_changed {
                    self.apply_cursor_for_point(px_x, px_y);
                    self.mark_hud_dirty_and_schedule();
                }

                if !locked
                    && !self.is_pointer_in_visible_hud(px_x, px_y)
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
                        self.shared.emit_input(ev);
                    }
                }
                Some(LRESULT(0))
            }

            WM_MOUSELEAVE => {
                self.tracking_mouse_leave = false;
                self.hud_hover.on_pointer_leave();
                self.hud_state.hovered_button = None;
                self.ensure_hud_timer();
                if !self.input.is_mouse_locked() {
                    unsafe {
                        SetCursor(Some(self.arrow_cursor));
                    }
                }
                Some(LRESULT(0))
            }

            WM_CAPTURECHANGED => {
                // Capture lost externally (e.g. UAC prompt or Alt+Tab): flush any held remote
                // mouse buttons without re-calling ReleaseCapture.
                if lparam.0 != self.hwnd.0 as isize {
                    self.release_mouse_capture_and_buttons(false);
                }
                Some(LRESULT(0))
            }

            WM_LBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if self.hud_hover.is_visible() {
                    let (dip_x, dip_y, dip_w) = self.client_to_dip(px_x, px_y);
                    let layout = HudLayout::compute(dip_w, self.input.is_mouse_locked());
                    if let Some(btn) = layout.hit_test_button(dip_x, dip_y) {
                        self.mouse_state.mark_hud_lbutton_down();
                        self.handle_hud_button(btn);
                        return Some(LRESULT(0));
                    }
                    if layout.contains_capsule(dip_x, dip_y) {
                        self.mouse_state.mark_hud_lbutton_down();
                        return Some(LRESULT(0));
                    }
                }
                self.handle_abs_button_down(MOUSE_BUTTON_LEFT, px_x, px_y);
                Some(LRESULT(0))
            }

            WM_LBUTTONUP => {
                self.handle_abs_button_up(MOUSE_BUTTON_LEFT);
                Some(LRESULT(0))
            }

            WM_RBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                self.handle_abs_button_down(MOUSE_BUTTON_RIGHT, px_x, px_y);
                Some(LRESULT(0))
            }

            WM_RBUTTONUP => {
                self.handle_abs_button_up(MOUSE_BUTTON_RIGHT);
                Some(LRESULT(0))
            }

            WM_MBUTTONDOWN => {
                let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                self.handle_abs_button_down(MOUSE_BUTTON_MIDDLE, px_x, px_y);
                Some(LRESULT(0))
            }

            WM_MBUTTONUP => {
                self.handle_abs_button_up(MOUSE_BUTTON_MIDDLE);
                Some(LRESULT(0))
            }

            WM_XBUTTONDOWN | WM_XBUTTONUP => {
                if !self.input.is_mouse_locked() {
                    let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                    let button = if xbtn == XBUTTON1 {
                        MOUSE_BUTTON_X1
                    } else {
                        MOUSE_BUTTON_X2
                    };
                    if msg == WM_XBUTTONDOWN {
                        let px_x = (lparam.0 & 0xFFFF) as i16 as i32;
                        let px_y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                        self.handle_abs_button_down(button, px_x, px_y);
                    } else {
                        self.handle_abs_button_up(button);
                    }
                }
                Some(LRESULT(1))
            }

            WM_MOUSEWHEEL => {
                if !self.input.is_mouse_locked() {
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: delta,
                            horizontal: 0,
                        });
                    }
                }
                Some(LRESULT(0))
            }

            WM_MOUSEHWHEEL => {
                if !self.input.is_mouse_locked() {
                    let delta = normalize_wheel_delta(((wparam.0 >> 16) & 0xFFFF) as u16 as i16);
                    if delta != 0 {
                        self.shared.emit_input(PlayerInputEvent::Scroll {
                            vertical: 0,
                            horizontal: delta,
                        });
                    }
                }
                Some(LRESULT(0))
            }

            WM_INPUT => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                self.input
                    .handle_wm_input(lparam, view_only, |ev| shared.emit_input(ev));
                Some(LRESULT(0))
            }

            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let view_only = self.shared.view_only.load(Ordering::Acquire);
                let shared = Arc::clone(&self.shared);
                let action = self.input.handle_wm_key(
                    wparam,
                    lparam,
                    true,
                    view_only,
                    |ev| shared.emit_input(ev),
                );
                self.dispatch_chord_action(action);
                Some(LRESULT(0))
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
                Some(LRESULT(0))
            }

            WM_SETFOCUS => {
                self.focused = true;
                self.sync_hook_state();
                self.apply_cursor_for_current_pos();
                Some(LRESULT(0))
            }

            WM_KILLFOCUS => {
                self.focused = false;
                self.release_mouse_capture_and_buttons(true);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.apply_cursor_for_current_pos();
                Some(LRESULT(0))
            }

            WM_ACTIVATE => {
                let active_state = (wparam.0 & 0xFFFF) as u32;
                if active_state == WA_INACTIVE {
                    self.focused = false;
                    self.release_mouse_capture_and_buttons(true);
                    let shared = Arc::clone(&self.shared);
                    self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                } else {
                    self.focused = true;
                    self.sync_hook_state();
                }
                self.apply_cursor_for_current_pos();
                Some(LRESULT(0))
            }

            WM_SETCURSOR => {
                let hit_test = (lparam.0 & 0xFFFF) as u32;
                if hit_test == HTCLIENT {
                    self.apply_cursor_for_current_pos();
                    return Some(LRESULT(1));
                }
                None
            }

            WM_CLOSE => {
                self.shared.closed.store(true, Ordering::Release);
                self.release_mouse_capture_and_buttons(true);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                self.shared.emit_control(PlayerControlEvent::WindowClosed);
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
                Some(LRESULT(0))
            }

            WM_DESTROY => {
                if self.hud_timer_active {
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), HUD_TIMER_ID);
                    }
                    self.hud_timer_active = false;
                }
                self.release_mouse_capture_and_buttons(true);
                let shared = Arc::clone(&self.shared);
                self.input.release_all_and_unhook(|ev| (shared.on_input)(ev));
                unsafe {
                    PostQuitMessage(0);
                }
                Some(LRESULT(0))
            }

            _ => None,
        }
    }
}

unsafe extern "system" fn player_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowRuntime;
    if !ptr.is_null() {
        if msg == WM_NCDESTROY {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = Box::from_raw(ptr);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let runtime = &mut *ptr;
        if let Some(res) = runtime.handle_message(msg, wparam, lparam) {
            return res;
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

    let class_name = w!("LinkPulseNativePlayerWindow");
    REGISTER_CLASS_ONCE.call_once(|| unsafe {
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
            lpfnWndProc: Some(player_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: Default::default(),
            hCursor: arrow_cursor,
            hbrBackground: Default::default(),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: class_name,
            hIconSm: Default::default(),
        };
        let _ = RegisterClassExW(&wc);
    });

    let video_w = shared.video_width.load(Ordering::Acquire).max(640);
    let video_h = shared.video_height.load(Ordering::Acquire).max(360);
    let (init_client_w, init_client_h) = compute_initial_client_size(video_w, video_h);

    let mut win_rect = RECT {
        left: 0,
        top: 0,
        right: init_client_w as i32,
        bottom: init_client_h as i32,
    };
    unsafe {
        let _ = AdjustWindowRectExForDpi(
            &mut win_rect,
            WS_OVERLAPPEDWINDOW,
            false,
            WINDOW_EX_STYLE(0),
            96,
        );
    }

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
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            (win_rect.right - win_rect.left).max(640),
            (win_rect.bottom - win_rect.top).max(360),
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

    // Enable native Windows 10/11 dark title bar.
    unsafe {
        let dark = BOOL(1);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const BOOL as *const c_void,
            size_of::<BOOL>() as u32,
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

    let runtime = Box::new(WindowRuntime {
        hwnd,
        shared: Arc::clone(&shared),
        renderer,
        input: Win32InputManager::new(hwnd),
        mouse_state: AbsoluteMouseState::new(),
        hud_hover: HudHoverController::new(),
        hud_state,
        hud_dirty: true,
        current_frame: None,
        client_width: client_w,
        client_height: client_h,
        dpi,
        fullscreen: false,
        saved_placement: WINDOWPLACEMENT::default(),
        saved_style: 0,
        saved_ex_style: 0,
        hud_timer_active: false,
        tracking_mouse_leave: false,
        focused: false,
        arrow_cursor,
        hand_cursor,
    });
    let runtime_ptr = Box::into_raw(runtime);

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, runtime_ptr as isize);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        // Perform initial black-frame present immediately so window shows cleanly.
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
                WM_APP_TOGGLE_MOUSE_LOCK,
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

/// Computes a comfortable initial windowed client size preserving the remote stream aspect ratio.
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
