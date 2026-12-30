//! Native Windows input capture:
//! - Office/absolute cursor mode using `geometry::map_view_point_to_video` (letterbox/pillarbox
//!   and DPI-compensated 1:1 pointer mapping).
//! - Locked relative cursor mode using Win32 Raw Input (`WM_INPUT` `MOUSE_MOVE_RELATIVE`) +
//!   `ClipCursor` + balanced `ShowCursor`.
//! - Foreground fullscreen/mouse-locked `WH_KEYBOARD_LL` hook backed by a wait-free SPSC atomic
//!   ring buffer + `HookKeyFilter` (preventing local stuck `Alt` on `Alt+Tab` focus entry and
//!   never blocking or allocating inside the hook callback).
//! - AltGr synthetic `VK_LCONTROL` filtering and OS key auto-repeat deduplication.
//! - 256-bit pressed-key bitmap + suppressed `KEY_UP` bitmap that flushes `KEY_UP` for every held
//!   key on `WM_KILLFOCUS`, view-only switch, local shortcut chords, or window close so the remote
//!   host never suffers stuck keys.
//! - Local `Ctrl+Alt+Shift+Q` escape chord and `Ctrl+Alt+Shift+M` / `Ctrl+Alt+Shift+Z` mouse-lock
//!   toggle chords.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, MapVirtualKeyW, MAPVK_VSC_TO_VK_EX, VK_CONTROL, VK_F, VK_G, VK_LCONTROL,
    VK_LMENU, VK_LSHIFT, VK_LWIN, VK_M, VK_MENU, VK_Q, VK_RCONTROL, VK_RETURN, VK_RMENU, VK_RSHIFT,
    VK_RWIN, VK_SHIFT, VK_Z,
};
use windows::Win32::UI::Input::{
    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, MOUSE_MOVE_ABSOLUTE, RAWINPUT,
    RAWINPUTDEVICE, RAWINPUTDEVICE_FLAGS, RAWINPUTHEADER, RIDEV_REMOVE, RID_INPUT, RIM_TYPEMOUSE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, ClipCursor, GetClientRect, GetForegroundWindow, GetMessageTime, PeekMessageW,
    PostMessageW, SetWindowsHookExW, ShowCursor, UnhookWindowsHookEx, HHOOK, KBDLLHOOKSTRUCT,
    LLKHF_EXTENDED, LLKHF_UP, MSG, PM_NOREMOVE, RI_MOUSE_BUTTON_4_DOWN, RI_MOUSE_BUTTON_4_UP,
    RI_MOUSE_BUTTON_5_DOWN, RI_MOUSE_BUTTON_5_UP, RI_MOUSE_HWHEEL, RI_MOUSE_LEFT_BUTTON_DOWN,
    RI_MOUSE_LEFT_BUTTON_UP, RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP,
    RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP, RI_MOUSE_WHEEL, WHEEL_DELTA,
    WH_KEYBOARD_LL, WM_APP, WM_KEYDOWN, WM_KEYFIRST, WM_KEYLAST, WM_KEYUP, WM_SYSKEYDOWN,
    WM_SYSKEYUP,
};

use crate::geometry::map_view_point_to_video;
use crate::{
    PlayerInputEvent, KEY_MODIFIER_ALT, KEY_MODIFIER_CTRL, KEY_MODIFIER_EXTENDED,
    KEY_MODIFIER_META, KEY_MODIFIER_SHIFT, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_MIDDLE,
    MOUSE_BUTTON_RIGHT, MOUSE_BUTTON_X1, MOUSE_BUTTON_X2,
};

/// Custom window message posted asynchronously by `WH_KEYBOARD_LL` when new hook events arrive.
pub const WM_APP_DRAIN_KEY_HOOK: u32 = WM_APP + 20;

/// Custom window message posted asynchronously when the user presses `Ctrl+Alt+Shift+Q`.
pub const WM_APP_ESCAPE_CHORD: u32 = WM_APP + 21;

/// Custom window message posted asynchronously when the user presses `Ctrl+Alt+Shift+M` or
/// `Ctrl+Alt+Shift+Z` to toggle relative Raw Input mouse lock.
pub const WM_APP_TOGGLE_MOUSE_LOCK: u32 = WM_APP + 22;

/// Custom window message posted asynchronously when the user presses `Ctrl+Alt+F` (no Shift)
/// to toggle borderless fullscreen even while `WH_KEYBOARD_LL` is active.
pub const WM_APP_TOGGLE_FULLSCREEN: u32 = WM_APP + 23;

/// Custom window message posted asynchronously when the user presses `Ctrl+Alt+G` (no Shift)
/// to toggle hiding the fullscreen floating ball.
pub const WM_APP_TOGGLE_FLOATING_BALL: u32 = WM_APP + 24;

/// Canonical shortcut chord specification shared between keyboard capture (`input_raw`) and
/// Direct2D HUD rendering (`hud_d2d`) so actual bindings and display text can never drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortcutSpec {
    pub modifiers: u8,
    pub vks: &'static [u8],
    pub label: &'static str,
}

impl ShortcutSpec {
    /// Returns `true` when pressing `vk` while `current_mods` are held completes this chord.
    #[inline]
    pub fn matches(&self, current_mods: u8, vk: u8, pressed: bool) -> bool {
        pressed && (current_mods & self.modifiers) == self.modifiers && self.vks.contains(&vk)
    }

    /// Formats the canonical chord label directly from `(self.modifiers, self.vks)` so unit tests
    /// can lock `self.label` to the exact bound keycodes.
    pub fn format_from_bindings(&self) -> String {
        let mut parts: Vec<&'static str> = Vec::with_capacity(4);
        if (self.modifiers & KEY_MODIFIER_CTRL) != 0 {
            parts.push("Ctrl");
        }
        if (self.modifiers & KEY_MODIFIER_ALT) != 0 {
            parts.push("Alt");
        }
        if (self.modifiers & KEY_MODIFIER_SHIFT) != 0 {
            parts.push("Shift");
        }
        if (self.modifiers & KEY_MODIFIER_META) != 0 {
            parts.push("Win");
        }
        let keys: Vec<String> = self
            .vks
            .iter()
            .map(|&vk| format!("{}", vk as char))
            .collect();
        let mut formatted = parts.join("+");
        if !formatted.is_empty() {
            formatted.push('+');
        }
        formatted.push_str(&keys.join("/"));
        formatted
    }
}

/// Canonical escape / disconnect chord (`Ctrl+Alt+Shift+Q`).
pub const ESCAPE_SHORTCUT: ShortcutSpec = ShortcutSpec {
    modifiers: KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT | KEY_MODIFIER_SHIFT,
    vks: &[VK_Q.0 as u8],
    label: "Ctrl+Alt+Shift+Q",
};

/// Canonical mouse-lock toggle chord (`Ctrl+Alt+Shift+M/Z`).
pub const MOUSE_LOCK_SHORTCUT: ShortcutSpec = ShortcutSpec {
    modifiers: KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT | KEY_MODIFIER_SHIFT,
    vks: &[VK_M.0 as u8, VK_Z.0 as u8],
    label: "Ctrl+Alt+Shift+M/Z",
};

/// Local chord action returned by key drains / fallback `WM_KEYDOWN` handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyChordAction {
    None,
    Escape,
    ToggleMouseLock,
}

/// Decision returned by `HookKeyFilter` for a `WH_KEYBOARD_LL` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKeyDecision {
    /// Do not forward to remote and pass through to `CallNextHookEx` (prevents local stuck keys
    /// such as releasing `Alt` after `Alt+Tab`bing into the player window).
    PassThrough,
    /// Forward to remote and consume locally (`return LRESULT(1)`).
    ForwardAndConsume,
    /// Forward to remote AND pass through to `CallNextHookEx` (used for system modifier `KEY_UP`
    /// so local OS modifier state can never stick).
    ForwardAndPassThrough,
}

/// Wait-free atomic 256-bit key ownership filter used inside `WH_KEYBOARD_LL`.
///
/// Tracks:
/// - `consumed`: keys whose `KEY_DOWN` was swallowed by this window while focused.
/// - `preexisting`: modifier keys already physically held when this window gained focus (e.g.
///   holding `Alt` during `Alt+Tab`), so neither their OS auto-repeat `KEY_DOWN` nor their
///   `KEY_UP` gets swallowed.
pub struct HookKeyFilter {
    consumed: [AtomicU64; 4],
    preexisting: [AtomicU64; 4],
}

impl HookKeyFilter {
    pub const fn new() -> Self {
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            consumed: [ZERO; 4],
            preexisting: [ZERO; 4],
        }
    }

    #[inline]
    fn word_and_bit(vk: u8) -> (usize, u64) {
        ((vk >> 6) as usize, 1u64 << (vk & 63))
    }

    pub fn clear(&self) {
        for i in 0..4 {
            self.consumed[i].store(0, Ordering::Release);
            self.preexisting[i].store(0, Ordering::Release);
        }
    }

    pub fn reset_with_preexisting(&self, held_vks: &[u8]) {
        self.clear();
        for &vk in held_vks {
            let (w, b) = Self::word_and_bit(vk);
            self.preexisting[w].fetch_or(b, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn mark_consumed(&self, vk: u8) {
        let (w, b) = Self::word_and_bit(vk);
        self.consumed[w].fetch_or(b, Ordering::AcqRel);
    }

    #[inline]
    pub fn is_consumed(&self, vk: u8) -> bool {
        let (w, b) = Self::word_and_bit(vk);
        (self.consumed[w].load(Ordering::Acquire) & b) != 0
    }

    #[inline]
    fn is_preexisting(&self, vk: u8) -> bool {
        let (w, b) = Self::word_and_bit(vk);
        (self.preexisting[w].load(Ordering::Acquire) & b) != 0
    }

    #[inline]
    fn take_bit(bitmap: &[AtomicU64; 4], vk: u8) -> bool {
        let (w, b) = Self::word_and_bit(vk);
        (bitmap[w].fetch_and(!b, Ordering::AcqRel) & b) != 0
    }

    #[inline]
    fn is_ctrl_alt_shift(vk: u8) -> bool {
        matches!(
            vk as u16,
            x if x == VK_MENU.0
                || x == VK_LMENU.0
                || x == VK_RMENU.0
                || x == VK_CONTROL.0
                || x == VK_LCONTROL.0
                || x == VK_RCONTROL.0
                || x == VK_SHIFT.0
                || x == VK_LSHIFT.0
                || x == VK_RSHIFT.0
        )
    }

    /// Evaluates whether a hook key transition should be forwarded and/or consumed locally.
    pub fn evaluate(&self, vk: u8, pressed: bool) -> HookKeyDecision {
        if pressed {
            if self.is_preexisting(vk) {
                // Modifier/key was already physically held before focus (e.g. Alt during Alt+Tab):
                // never swallow auto-repeat KEY_DOWN or its upcoming KEY_UP.
                return HookKeyDecision::PassThrough;
            }
            self.mark_consumed(vk);
            HookKeyDecision::ForwardAndConsume
        } else {
            let was_preexisting = Self::take_bit(&self.preexisting, vk);
            let was_consumed = Self::take_bit(&self.consumed, vk);
            if !was_consumed || was_preexisting {
                // Never swallow KEY_UP for a key whose KEY_DOWN was not consumed by this window.
                HookKeyDecision::PassThrough
            } else if Self::is_ctrl_alt_shift(vk) {
                // Send KEY_UP to remote AND let local OS observe modifier release so local
                // Alt/Ctrl/Shift can never remain stuck under focus races.
                HookKeyDecision::ForwardAndPassThrough
            } else {
                HookKeyDecision::ForwardAndConsume
            }
        }
    }
}

/// Unpacked low-level keyboard event transferred from `WH_KEYBOARD_LL` to the UI thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawHookKeyEvent {
    pub vk_code: u16,
    pub scan_code: u16,
    pub extended: bool,
    pub pressed: bool,
}

impl RawHookKeyEvent {
    #[inline]
    pub const fn pack(self) -> u64 {
        (self.vk_code as u64)
            | ((self.scan_code as u64) << 16)
            | ((self.extended as u64) << 32)
            | ((self.pressed as u64) << 33)
    }

    #[inline]
    pub const fn unpack(bits: u64) -> Self {
        Self {
            vk_code: (bits & 0xFFFF) as u16,
            scan_code: ((bits >> 16) & 0xFFFF) as u16,
            extended: ((bits >> 32) & 1) != 0,
            pressed: ((bits >> 33) & 1) != 0,
        }
    }
}

/// Wait-free bounded SPSC ring buffer used inside `WH_KEYBOARD_LL` so the hook callback NEVER
/// blocks, allocates, or acquires a mutex.
pub struct LockFreeKeyRing {
    slots: [AtomicU64; 256],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl LockFreeKeyRing {
    pub const fn new() -> Self {
        // Const-initialize 256 AtomicU64 slots without heap allocation.
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            slots: [ZERO; 256],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    /// Wait-free push (called from `WH_KEYBOARD_LL`). Returns `false` only if full.
    pub fn push(&self, ev: RawHookKeyEvent) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let next = (head + 1) & 0xFF;
        if next == self.tail.load(Ordering::Acquire) {
            return false;
        }
        self.slots[head].store(ev.pack(), Ordering::Relaxed);
        self.head.store(next, Ordering::Release);
        true
    }

    /// Wait-free pop (called from the UI thread message handler).
    pub fn pop(&self) -> Option<RawHookKeyEvent> {
        let tail = self.tail.load(Ordering::Relaxed);
        if tail == self.head.load(Ordering::Acquire) {
            return None;
        }
        let bits = self.slots[tail].load(Ordering::Relaxed);
        self.tail.store((tail + 1) & 0xFF, Ordering::Release);
        Some(RawHookKeyEvent::unpack(bits))
    }

    /// Clears any queued entries.
    pub fn clear(&self) {
        let head = self.head.load(Ordering::Acquire);
        self.tail.store(head, Ordering::Release);
    }
}

static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOK_TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
static HOOK_Q_HELD: AtomicBool = AtomicBool::new(false);
static HOOK_SUPPRESS_Q_UP: AtomicBool = AtomicBool::new(false);
static HOOK_M_HELD: AtomicBool = AtomicBool::new(false);
static HOOK_SUPPRESS_M_UP: AtomicBool = AtomicBool::new(false);
static HOOK_Z_HELD: AtomicBool = AtomicBool::new(false);
static HOOK_SUPPRESS_Z_UP: AtomicBool = AtomicBool::new(false);
static HOOK_F_HELD: AtomicBool = AtomicBool::new(false);
static HOOK_SUPPRESS_F_UP: AtomicBool = AtomicBool::new(false);
static HOOK_G_HELD: AtomicBool = AtomicBool::new(false);
static HOOK_SUPPRESS_G_UP: AtomicBool = AtomicBool::new(false);
static KEY_HOOK_RING: LockFreeKeyRing = LockFreeKeyRing::new();
static HOOK_KEY_FILTER: HookKeyFilter = HookKeyFilter::new();

/// Returns `true` when a `WH_KEYBOARD_LL` event is the synthetic `VK_LCONTROL` injected by
/// Windows immediately before `VK_RMENU` on AltGr keyboard layouts (`scanCode == 0x21D`).
#[inline]
pub fn is_altgr_synthetic_lctrl_ll(vk_code: u32, scan_code: u32) -> bool {
    vk_code as u16 == VK_LCONTROL.0 && (scan_code & 0x200) != 0
}

/// Returns `true` when a peeked `WM_KEY*` message immediately following `VK_LCONTROL` is a
/// same-timestamp `VK_RMENU` in the same press/release direction (Windows AltGr pair).
#[inline]
pub fn is_altgr_paired_rmenu(
    cur_pressed: bool,
    cur_time: u32,
    next_msg: u32,
    next_wparam: usize,
    next_lparam: isize,
    next_time: u32,
) -> bool {
    if next_time != cur_time {
        return false;
    }
    let matching_dir = if cur_pressed {
        next_msg == WM_KEYDOWN || next_msg == WM_SYSKEYDOWN
    } else {
        next_msg == WM_KEYUP || next_msg == WM_SYSKEYUP
    };
    if !matching_dir {
        return false;
    }
    let next_vk = (next_wparam & 0xFFFF) as u16;
    let next_extended = ((next_lparam as u32) & (1 << 24)) != 0;
    (next_vk == VK_MENU.0 && next_extended) || next_vk == VK_RMENU.0
}

/// Returns `true` if a Win32 `WM_KEYDOWN`/`WM_SYSKEYDOWN` `lParam` indicates a key auto-repeat
/// (bit 30 = previous key state was already down).
#[inline]
pub const fn is_wm_key_repeat(pressed: bool, lparam: isize) -> bool {
    pressed && ((lparam as u32) & (1 << 30)) != 0
}

/// Normalizes a Win32 Virtual Key code + scan code + extended bit into a canonical Moonlight/Win32
/// VK (distinguishing Left/Right modifiers) and its `extended` flag.
pub fn normalize_win32_vk(vk_code: u32, scan_code: u32, extended: bool) -> (u8, bool) {
    let vk = vk_code as u16;
    match vk {
        x if x == VK_SHIFT.0 => {
            // Scan code 0x36 is Right Shift on AT/PS2/USB keyboards; fallback to MapVirtualKeyW.
            if scan_code == 0x36 {
                (VK_RSHIFT.0 as u8, false)
            } else {
                let mapped = unsafe { MapVirtualKeyW(scan_code, MAPVK_VSC_TO_VK_EX) } as u16;
                if mapped == VK_RSHIFT.0 {
                    (VK_RSHIFT.0 as u8, false)
                } else {
                    (VK_LSHIFT.0 as u8, false)
                }
            }
        }
        x if x == VK_CONTROL.0 => {
            if extended {
                (VK_RCONTROL.0 as u8, true)
            } else {
                (VK_LCONTROL.0 as u8, false)
            }
        }
        x if x == VK_MENU.0 => {
            if extended {
                (VK_RMENU.0 as u8, true)
            } else {
                (VK_LMENU.0 as u8, false)
            }
        }
        x if x == VK_RCONTROL.0 => (VK_RCONTROL.0 as u8, true),
        x if x == VK_RMENU.0 => (VK_RMENU.0 as u8, true),
        x if x == VK_LWIN.0 => (VK_LWIN.0 as u8, true),
        x if x == VK_RWIN.0 => (VK_RWIN.0 as u8, true),
        x if x == VK_RETURN.0 => (VK_RETURN.0 as u8, extended),
        other => ((other & 0xFF) as u8, extended),
    }
}

/// Pure-Rust 256-bit pressed-key bitmap and Moonlight modifier tracker.
///
/// Prevents remote stuck keys by guaranteeing every pressed VK receives a matching `KEY_UP`
/// whenever the local window loses focus (`WM_KILLFOCUS`), enters view-only mode, triggers a
/// local shortcut chord, or closes.
#[derive(Debug, Clone, Default)]
pub struct KeyStateTracker {
    pressed_bitmap: [u64; 4],
    extended_bitmap: [u64; 4],
    suppressed_up_bitmap: [u64; 4],
}

impl KeyStateTracker {
    pub const fn new() -> Self {
        Self {
            pressed_bitmap: [0; 4],
            extended_bitmap: [0; 4],
            suppressed_up_bitmap: [0; 4],
        }
    }

    #[inline]
    pub fn is_pressed(&self, vk: u8) -> bool {
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (self.pressed_bitmap[word] & bit) != 0
    }

    #[inline]
    fn is_extended(&self, vk: u8) -> bool {
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (self.extended_bitmap[word] & bit) != 0
    }

    #[inline]
    fn is_suppressed_up(&self, vk: u8) -> bool {
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        (self.suppressed_up_bitmap[word] & bit) != 0
    }

    #[inline]
    fn set_bit(bitmap: &mut [u64; 4], vk: u8, value: bool) {
        let word = (vk >> 6) as usize;
        let bit = 1u64 << (vk & 63);
        if value {
            bitmap[word] |= bit;
        } else {
            bitmap[word] &= !bit;
        }
    }

    /// Consumes a pending `KEY_UP` suppression for `vk`, returning `true` if this release should
    /// be dropped rather than forwarded to the remote host.
    pub fn take_suppressed_key_up(&mut self, vk: u8) -> bool {
        if self.is_suppressed_up(vk) {
            Self::set_bit(&mut self.suppressed_up_bitmap, vk, false);
            true
        } else {
            false
        }
    }

    /// Computes Moonlight/Sunshine modifier bitmask from currently tracked pressed modifiers.
    pub fn current_modifiers(&self) -> u8 {
        let mut mods = 0u8;
        if self.is_pressed(VK_LSHIFT.0 as u8)
            || self.is_pressed(VK_RSHIFT.0 as u8)
            || self.is_pressed(VK_SHIFT.0 as u8)
        {
            mods |= KEY_MODIFIER_SHIFT;
        }
        if self.is_pressed(VK_LCONTROL.0 as u8)
            || self.is_pressed(VK_RCONTROL.0 as u8)
            || self.is_pressed(VK_CONTROL.0 as u8)
        {
            mods |= KEY_MODIFIER_CTRL;
        }
        if self.is_pressed(VK_LMENU.0 as u8)
            || self.is_pressed(VK_RMENU.0 as u8)
            || self.is_pressed(VK_MENU.0 as u8)
        {
            mods |= KEY_MODIFIER_ALT;
        }
        if self.is_pressed(VK_LWIN.0 as u8) || self.is_pressed(VK_RWIN.0 as u8) {
            mods |= KEY_MODIFIER_META;
        }
        mods
    }

    /// Returns `true` if `vk` being pressed completes the canonical escape/disconnect chord
    /// (`ESCAPE_SHORTCUT`: `Ctrl+Alt+Shift+Q`).
    pub fn is_escape_chord(&self, vk: u8, pressed: bool) -> bool {
        ESCAPE_SHORTCUT.matches(self.current_modifiers(), vk, pressed)
    }

    /// Returns `true` if `vk` being pressed completes the canonical mouse-lock toggle chord
    /// (`MOUSE_LOCK_SHORTCUT`: `Ctrl+Alt+Shift+M` or `Ctrl+Alt+Shift+Z`).
    pub fn is_mouse_lock_chord(&self, vk: u8, pressed: bool) -> bool {
        MOUSE_LOCK_SHORTCUT.matches(self.current_modifiers(), vk, pressed)
    }

    /// Releases all currently held keys (e.g. `Ctrl`, `Alt`, `Shift`) when a local chord triggers,
    /// and suppresses both the trigger key's upcoming `KEY_UP` (`Q_UP`/`M_UP`/`Z_UP`) and any
    /// redundant physical releases of the already-released modifier keys.
    pub fn trigger_chord(
        &mut self,
        trigger_vk: u8,
        suppress_trigger_up: bool,
    ) -> Vec<PlayerInputEvent> {
        let released = self.release_all_pressed();
        for ev in &released {
            if let PlayerInputEvent::Key { vk_code, .. } = *ev {
                Self::set_bit(&mut self.suppressed_up_bitmap, vk_code as u8, true);
            }
        }
        if suppress_trigger_up {
            Self::set_bit(&mut self.suppressed_up_bitmap, trigger_vk, true);
        }
        released
    }

    /// Records a key transition and produces the corresponding `PlayerInputEvent::Key`.
    pub fn record_key(&mut self, vk: u8, extended: bool, pressed: bool) -> PlayerInputEvent {
        Self::set_bit(&mut self.pressed_bitmap, vk, pressed);
        if pressed {
            Self::set_bit(&mut self.extended_bitmap, vk, extended);
            // A fresh physical key press always cancels any stale KEY_UP suppression for this key.
            Self::set_bit(&mut self.suppressed_up_bitmap, vk, false);
        } else {
            Self::set_bit(&mut self.extended_bitmap, vk, false);
        }

        let mut modifiers = self.current_modifiers();
        if extended {
            modifiers |= KEY_MODIFIER_EXTENDED;
        }
        PlayerInputEvent::Key {
            vk_code: vk as i16,
            pressed,
            modifiers,
        }
    }

    /// Traverses the 256-bit key bitmap and synthesizes `KEY_UP` events for every key currently
    /// held down, then clears the bitmap to zero.
    pub fn release_all_pressed(&mut self) -> Vec<PlayerInputEvent> {
        let mut events = Vec::new();
        for word_idx in 0..4 {
            let mut bits = self.pressed_bitmap[word_idx];
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let vk = ((word_idx << 6) | tz) as u8;
                let ext = self.is_extended(vk);
                events.push(PlayerInputEvent::Key {
                    vk_code: vk as i16,
                    pressed: false,
                    modifiers: if ext { KEY_MODIFIER_EXTENDED } else { 0 },
                });
                bits &= bits - 1;
            }
            self.pressed_bitmap[word_idx] = 0;
            self.extended_bitmap[word_idx] = 0;
        }
        events
    }

    /// Clears all pending `KEY_UP` suppressions (used on focus loss / window close).
    pub fn clear_suppressed_ups(&mut self) {
        self.suppressed_up_bitmap = [0; 4];
    }

    /// Returns total number of currently pressed keys.
    pub fn pressed_count(&self) -> u32 {
        self.pressed_bitmap.iter().map(|w| w.count_ones()).sum()
    }
}

/// Low-level keyboard hook procedure (`WH_KEYBOARD_LL`).
///
/// Strictly wait-free: performs only atomic operations, a single wait-free ring push, and an
/// asynchronous `PostMessageW`. Never locks a mutex, allocates memory, or runs user callbacks.
/// Installed ONLY in fullscreen or mouse-locked mode (matching upstream `CSK_FULLSCREEN`) and
/// guarded by `HookKeyFilter` so `Alt+Tab` focus entry can never stick local modifiers.
unsafe extern "system" fn ll_keyboard_proc(
    n_code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if n_code >= 0 && HOOK_ACTIVE.load(Ordering::Acquire) {
        let target_raw = HOOK_TARGET_HWND.load(Ordering::Acquire);
        if target_raw != 0 {
            let target_hwnd = HWND(target_raw as *mut c_void);
            if GetForegroundWindow() == target_hwnd && lparam.0 != 0 {
                let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);

                // Drop Windows AltGr-synthesized fake VK_LCONTROL (scanCode 0x21D) before VK_RMENU.
                if is_altgr_synthetic_lctrl_ll(kb.vkCode, kb.scanCode) {
                    return LRESULT(1);
                }

                let is_up = (kb.flags.0 & LLKHF_UP.0) != 0;
                let msg = wparam.0 as u32;
                let is_pressed = !is_up && (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
                let extended = (kb.flags.0 & LLKHF_EXTENDED.0) != 0;
                let vk_u16 = kb.vkCode as u16;
                let vk_u8 = (vk_u16 & 0xFF) as u8;

                // Suppress matching Q_UP / M_UP / Z_UP right in the hook if a chord was triggered.
                if !is_pressed && vk_u16 == VK_Q.0 {
                    HOOK_Q_HELD.store(false, Ordering::Release);
                    if HOOK_SUPPRESS_Q_UP.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                }
                if !is_pressed && vk_u16 == VK_M.0 {
                    HOOK_M_HELD.store(false, Ordering::Release);
                    if HOOK_SUPPRESS_M_UP.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                }
                if !is_pressed && vk_u16 == VK_Z.0 {
                    HOOK_Z_HELD.store(false, Ordering::Release);
                    if HOOK_SUPPRESS_Z_UP.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                }
                if !is_pressed && vk_u16 == VK_F.0 {
                    HOOK_F_HELD.store(false, Ordering::Release);
                    if HOOK_SUPPRESS_F_UP.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                }
                if !is_pressed && vk_u16 == VK_G.0 {
                    HOOK_G_HELD.store(false, Ordering::Release);
                    if HOOK_SUPPRESS_G_UP.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                }

                // Fast local chord detection using canonical `ESCAPE_SHORTCUT` (`Ctrl+Alt+Shift+Q`),
                // `MOUSE_LOCK_SHORTCUT` (`Ctrl+Alt+Shift+M/Z`), and UU fullscreen chords
                // (`Ctrl+Alt+F` fullscreen toggle, `Ctrl+Alt+G` floating ball visibility toggle).
                if is_pressed
                    && (ESCAPE_SHORTCUT.vks.contains(&vk_u8)
                        || MOUSE_LOCK_SHORTCUT.vks.contains(&vk_u8)
                        || vk_u16 == VK_F.0
                        || vk_u16 == VK_G.0)
                {
                    let mut mods = 0u8;
                    if HOOK_KEY_FILTER.is_consumed(VK_LCONTROL.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_RCONTROL.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_CONTROL.0 as u8)
                        || (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0
                    {
                        mods |= KEY_MODIFIER_CTRL;
                    }
                    if HOOK_KEY_FILTER.is_consumed(VK_LMENU.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_RMENU.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_MENU.0 as u8)
                        || (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0
                    {
                        mods |= KEY_MODIFIER_ALT;
                    }
                    if HOOK_KEY_FILTER.is_consumed(VK_LSHIFT.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_RSHIFT.0 as u8)
                        || HOOK_KEY_FILTER.is_consumed(VK_SHIFT.0 as u8)
                        || (GetAsyncKeyState(VK_SHIFT.0 as i32) as u16 & 0x8000) != 0
                    {
                        mods |= KEY_MODIFIER_SHIFT;
                    }
                    if (mods & (KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT))
                        == (KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT)
                        && (mods & KEY_MODIFIER_SHIFT) == 0
                    {
                        if vk_u16 == VK_F.0 {
                            if !HOOK_F_HELD.swap(true, Ordering::AcqRel) {
                                HOOK_SUPPRESS_F_UP.store(true, Ordering::Release);
                                let _ = PostMessageW(
                                    Some(target_hwnd),
                                    WM_APP_TOGGLE_FULLSCREEN,
                                    WPARAM(0),
                                    LPARAM(0),
                                );
                            }
                            return LRESULT(1);
                        }
                        if vk_u16 == VK_G.0 {
                            if !HOOK_G_HELD.swap(true, Ordering::AcqRel) {
                                HOOK_SUPPRESS_G_UP.store(true, Ordering::Release);
                                let _ = PostMessageW(
                                    Some(target_hwnd),
                                    WM_APP_TOGGLE_FLOATING_BALL,
                                    WPARAM(0),
                                    LPARAM(0),
                                );
                            }
                            return LRESULT(1);
                        }
                    }
                    if ESCAPE_SHORTCUT.matches(mods, vk_u8, true) {
                        if !HOOK_Q_HELD.swap(true, Ordering::AcqRel) {
                            HOOK_SUPPRESS_Q_UP.store(true, Ordering::Release);
                            let _ = PostMessageW(
                                Some(target_hwnd),
                                WM_APP_ESCAPE_CHORD,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                        return LRESULT(1);
                    }
                    if MOUSE_LOCK_SHORTCUT.matches(mods, vk_u8, true) {
                        if vk_u16 == VK_M.0 {
                            if !HOOK_M_HELD.swap(true, Ordering::AcqRel) {
                                HOOK_SUPPRESS_M_UP.store(true, Ordering::Release);
                                let _ = PostMessageW(
                                    Some(target_hwnd),
                                    WM_APP_TOGGLE_MOUSE_LOCK,
                                    WPARAM(0),
                                    LPARAM(0),
                                );
                            }
                        } else if !HOOK_Z_HELD.swap(true, Ordering::AcqRel) {
                            HOOK_SUPPRESS_Z_UP.store(true, Ordering::Release);
                            let _ = PostMessageW(
                                Some(target_hwnd),
                                WM_APP_TOGGLE_MOUSE_LOCK,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                        return LRESULT(1);
                    }
                }

                match HOOK_KEY_FILTER.evaluate(vk_u8, is_pressed) {
                    HookKeyDecision::PassThrough => {}
                    HookKeyDecision::ForwardAndConsume => {
                        let ev = RawHookKeyEvent {
                            vk_code: vk_u16,
                            scan_code: kb.scanCode as u16,
                            extended,
                            pressed: is_pressed,
                        };
                        if KEY_HOOK_RING.push(ev) {
                            let _ = PostMessageW(
                                Some(target_hwnd),
                                WM_APP_DRAIN_KEY_HOOK,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                        return LRESULT(1);
                    }
                    HookKeyDecision::ForwardAndPassThrough => {
                        let ev = RawHookKeyEvent {
                            vk_code: vk_u16,
                            scan_code: kb.scanCode as u16,
                            extended,
                            pressed: is_pressed,
                        };
                        if KEY_HOOK_RING.push(ev) {
                            let _ = PostMessageW(
                                Some(target_hwnd),
                                WM_APP_DRAIN_KEY_HOOK,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                        // Fall through to CallNextHookEx so local OS releases the modifier cleanly.
                    }
                }
            }
        }
    }

    CallNextHookEx(None, n_code, wparam, lparam)
}

/// Manages Raw Input mouse locking, `WH_KEYBOARD_LL` lifecycle, and stuck-key prevention on the
/// Win32 UI thread.
pub(crate) struct Win32InputManager {
    hwnd: HWND,
    kb_hook: Option<HHOOK>,
    mouse_locked: bool,
    cursor_hidden: bool,
    key_tracker: KeyStateTracker,
}

impl Win32InputManager {
    pub(crate) fn new(hwnd: HWND) -> Self {
        Self {
            hwnd,
            kb_hook: None,
            mouse_locked: false,
            cursor_hidden: false,
            key_tracker: KeyStateTracker::new(),
        }
    }

    #[inline]
    pub(crate) fn is_mouse_locked(&self) -> bool {
        self.mouse_locked
    }

    /// Installs or removes `WH_KEYBOARD_LL` depending on foreground focus, fullscreen/mouse-lock,
    /// and view-only state.
    pub(crate) fn sync_keyboard_hook(&mut self, should_capture: bool) {
        if should_capture {
            if self.kb_hook.is_none() {
                // Snapshot modifiers already held down before gaining focus (e.g. Alt during
                // Alt+Tab) so neither their auto-repeat KEY_DOWN nor their KEY_UP is swallowed.
                let modifier_vks: [u16; 11] = [
                    VK_LSHIFT.0,
                    VK_RSHIFT.0,
                    VK_SHIFT.0,
                    VK_LCONTROL.0,
                    VK_RCONTROL.0,
                    VK_CONTROL.0,
                    VK_LMENU.0,
                    VK_RMENU.0,
                    VK_MENU.0,
                    VK_LWIN.0,
                    VK_RWIN.0,
                ];
                let mut held = [0u8; 11];
                let mut held_len = 0usize;
                unsafe {
                    for &vk in &modifier_vks {
                        if (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 {
                            held[held_len] = vk as u8;
                            held_len += 1;
                        }
                    }
                }
                HOOK_KEY_FILTER.reset_with_preexisting(&held[..held_len]);
                KEY_HOOK_RING.clear();
            }
            HOOK_TARGET_HWND.store(self.hwnd.0 as isize, Ordering::Release);
            HOOK_ACTIVE.store(true, Ordering::Release);
            if self.kb_hook.is_none() {
                unsafe {
                    match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0) {
                        Ok(hook) => {
                            self.kb_hook = Some(hook);
                        }
                        Err(err) => {
                            tracing::warn!("SetWindowsHookExW(WH_KEYBOARD_LL) failed: {err}");
                        }
                    }
                }
            }
        } else {
            HOOK_ACTIVE.store(false, Ordering::Release);
            HOOK_Q_HELD.store(false, Ordering::Release);
            HOOK_M_HELD.store(false, Ordering::Release);
            HOOK_Z_HELD.store(false, Ordering::Release);
            HOOK_F_HELD.store(false, Ordering::Release);
            HOOK_G_HELD.store(false, Ordering::Release);
            if let Some(hook) = self.kb_hook.take() {
                unsafe {
                    let _ = UnhookWindowsHookEx(hook);
                }
            }
            HOOK_KEY_FILTER.clear();
            KEY_HOOK_RING.clear();
        }
    }

    /// Enables or disables Raw Input relative mouse capture + `ClipCursor` confinement.
    pub(crate) fn set_mouse_lock(&mut self, lock: bool) {
        if self.mouse_locked == lock {
            return;
        }
        unsafe {
            if lock {
                let rid = [RAWINPUTDEVICE {
                    usUsagePage: 0x01, // HID_USAGE_PAGE_GENERIC
                    usUsage: 0x02,     // HID_USAGE_GENERIC_MOUSE
                    dwFlags: RAWINPUTDEVICE_FLAGS(0),
                    hwndTarget: self.hwnd,
                }];
                if let Err(err) =
                    RegisterRawInputDevices(&rid, size_of::<RAWINPUTDEVICE>() as u32)
                {
                    tracing::warn!("RegisterRawInputDevices(enable) failed: {err}");
                    return;
                }
                self.update_clip_cursor(true);
                if !self.cursor_hidden {
                    ShowCursor(false);
                    self.cursor_hidden = true;
                }
                self.mouse_locked = true;
            } else {
                let rid = [RAWINPUTDEVICE {
                    usUsagePage: 0x01,
                    usUsage: 0x02,
                    dwFlags: RIDEV_REMOVE,
                    hwndTarget: HWND::default(),
                }];
                let _ = RegisterRawInputDevices(&rid, size_of::<RAWINPUTDEVICE>() as u32);
                self.update_clip_cursor(false);
                if self.cursor_hidden {
                    ShowCursor(true);
                    self.cursor_hidden = false;
                }
                self.mouse_locked = false;
            }
        }
    }

    /// Recomputes `ClipCursor` screen rectangle when window moves/resizes during mouse lock.
    pub(crate) fn update_clip_cursor(&self, clip: bool) {
        unsafe {
            if !clip {
                let _ = ClipCursor(None);
                return;
            }
            let mut rc = RECT::default();
            if GetClientRect(self.hwnd, &mut rc).is_ok() {
                let mut tl = POINT {
                    x: rc.left,
                    y: rc.top,
                };
                let mut br = POINT {
                    x: rc.right,
                    y: rc.bottom,
                };
                let _ = ClientToScreen(self.hwnd, &mut tl);
                let _ = ClientToScreen(self.hwnd, &mut br);
                let screen_rc = RECT {
                    left: tl.x,
                    top: tl.y,
                    right: br.x,
                    bottom: br.y,
                };
                let _ = ClipCursor(Some(&screen_rc));
            }
        }
    }

    /// Called on the UI thread when `WH_KEYBOARD_LL` posted `WM_APP_ESCAPE_CHORD` or
    /// `WM_APP_TOGGLE_MOUSE_LOCK`. Releases all held modifiers and arms `KEY_UP` suppression
    /// for `Q` / `M` / `Z` if the physical key-up hasn't already been consumed in the hook.
    pub(crate) fn on_hook_chord_triggered<F>(&mut self, action: KeyChordAction, mut emit: F)
    where
        F: FnMut(PlayerInputEvent),
    {
        let (trigger_vk, still_pending_up) = match action {
            KeyChordAction::Escape => (
                VK_Q.0 as u8,
                HOOK_SUPPRESS_Q_UP.swap(false, Ordering::AcqRel),
            ),
            KeyChordAction::ToggleMouseLock => {
                let pending_m = HOOK_SUPPRESS_M_UP.swap(false, Ordering::AcqRel);
                let pending_z = HOOK_SUPPRESS_Z_UP.swap(false, Ordering::AcqRel);
                if pending_z {
                    (VK_Z.0 as u8, true)
                } else {
                    (VK_M.0 as u8, pending_m)
                }
            }
            KeyChordAction::None => return,
        };
        for ev in self.key_tracker.trigger_chord(trigger_vk, still_pending_up) {
            emit(ev);
        }
    }

    /// Drains all events queued by `WH_KEYBOARD_LL` and emits normalized `PlayerInputEvent::Key`
    /// items through `emit`. Returns any detected local shortcut chord.
    pub(crate) fn drain_hook_keys<F>(&mut self, view_only: bool, mut emit: F) -> KeyChordAction
    where
        F: FnMut(PlayerInputEvent),
    {
        let mut chord_action = KeyChordAction::None;
        while let Some(raw) = KEY_HOOK_RING.pop() {
            if is_altgr_synthetic_lctrl_ll(raw.vk_code as u32, raw.scan_code as u32) {
                continue;
            }
            let (vk, ext) =
                normalize_win32_vk(raw.vk_code as u32, raw.scan_code as u32, raw.extended);
            if raw.pressed && self.key_tracker.is_pressed(vk) {
                // Filter OS auto-repeat keydowns while key is already held.
                continue;
            }
            if !raw.pressed && self.key_tracker.take_suppressed_key_up(vk) {
                continue;
            }
            if self.key_tracker.is_escape_chord(vk, raw.pressed) {
                for ev in self.key_tracker.trigger_chord(vk, true) {
                    emit(ev);
                }
                chord_action = KeyChordAction::Escape;
                continue;
            }
            if self.key_tracker.is_mouse_lock_chord(vk, raw.pressed) {
                for ev in self.key_tracker.trigger_chord(vk, true) {
                    emit(ev);
                }
                chord_action = KeyChordAction::ToggleMouseLock;
                continue;
            }
            if !view_only {
                // Skip orphan KEY_UP for keys that were already flushed (e.g. after escape chord).
                if !raw.pressed && !self.key_tracker.is_pressed(vk) {
                    continue;
                }
                let ev = self.key_tracker.record_key(vk, ext, raw.pressed);
                emit(ev);
            }
        }
        chord_action
    }

    /// Standard `WM_KEYDOWN`/`WM_SYSKEYDOWN`/`WM_KEYUP`/`WM_SYSKEYUP` handler used in windowed
    /// office mode (when `WH_KEYBOARD_LL` is not installed).
    pub(crate) fn handle_wm_key<F>(
        &mut self,
        wparam: WPARAM,
        lparam: LPARAM,
        pressed: bool,
        view_only: bool,
        mut emit: F,
    ) -> KeyChordAction
    where
        F: FnMut(PlayerInputEvent),
    {
        // When WH_KEYBOARD_LL is active, it owns all keyboard forwarding; ignore pass-through
        // WM_KEYUP / WM_SYSKEYUP notifications so we never duplicate or leak orphan releases.
        if self.kb_hook.is_some() {
            return KeyChordAction::None;
        }
        // Filter Win32 auto-repeat WM_KEYDOWN/WM_SYSKEYDOWN messages (bit 30 set).
        if is_wm_key_repeat(pressed, lparam.0) {
            return KeyChordAction::None;
        }

        let scan_code = ((lparam.0 as u32) >> 16) & 0xFF;
        let extended = ((lparam.0 as u32) & (1 << 24)) != 0;
        let (vk, ext) = normalize_win32_vk(wparam.0 as u32, scan_code, extended);

        // Filter Windows AltGr-synthesized VK_LCONTROL paired with an immediate same-timestamp VK_RMENU.
        if vk == VK_LCONTROL.0 as u8 {
            let cur_time = unsafe { GetMessageTime() as u32 };
            let mut next_msg = MSG::default();
            let has_next = unsafe {
                PeekMessageW(
                    &mut next_msg,
                    Some(self.hwnd),
                    WM_KEYFIRST,
                    WM_KEYLAST,
                    PM_NOREMOVE,
                )
                .as_bool()
            };
            if has_next
                && is_altgr_paired_rmenu(
                    pressed,
                    cur_time,
                    next_msg.message,
                    next_msg.wParam.0,
                    next_msg.lParam.0,
                    next_msg.time,
                )
            {
                return KeyChordAction::None;
            }
        }

        if !pressed && self.key_tracker.take_suppressed_key_up(vk) {
            return KeyChordAction::None;
        }

        if self.key_tracker.is_escape_chord(vk, pressed) {
            for ev in self.key_tracker.trigger_chord(vk, true) {
                emit(ev);
            }
            return KeyChordAction::Escape;
        }
        if self.key_tracker.is_mouse_lock_chord(vk, pressed) {
            for ev in self.key_tracker.trigger_chord(vk, true) {
                emit(ev);
            }
            return KeyChordAction::ToggleMouseLock;
        }

        if !view_only {
            if !pressed && !self.key_tracker.is_pressed(vk) {
                return KeyChordAction::None;
            }
            let ev = self.key_tracker.record_key(vk, ext, pressed);
            emit(ev);
        }
        KeyChordAction::None
    }

    /// Parses a `WM_INPUT` Raw Input mouse packet (relative delta + buttons + wheel).
    /// `hud_captured_buttons` suppresses any matching button-up for a click that started on the HUD
    /// (for example, clicking the HUD mouse-lock button).
    pub(crate) fn handle_wm_input<F>(
        &self,
        lparam: LPARAM,
        view_only: bool,
        hud_captured_buttons: &mut u8,
        mut emit: F,
    ) where
        F: FnMut(PlayerInputEvent),
    {
        if !self.mouse_locked || view_only {
            return;
        }

        let mut buf = [0u8; 64];
        let mut size = buf.len() as u32;
        let read = unsafe {
            GetRawInputData(
                HRAWINPUT(lparam.0 as *mut c_void),
                RID_INPUT,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                size_of::<RAWINPUTHEADER>() as u32,
            )
        };
        if read == u32::MAX
            || (read as usize) < size_of::<RAWINPUTHEADER>()
            || size_of::<RAWINPUT>() > buf.len()
        {
            return;
        }

        // SAFETY: `buf` is large enough for RAWINPUT (<= 48 bytes on x64) and aligned copy via read_unaligned.
        let raw = unsafe { (buf.as_ptr() as *const RAWINPUT).read_unaligned() };
        if raw.header.dwType != RIM_TYPEMOUSE.0 {
            return;
        }

        let mouse = unsafe { raw.data.mouse };
        if (mouse.usFlags.0 & MOUSE_MOVE_ABSOLUTE.0) == 0 && (mouse.lLastX != 0 || mouse.lLastY != 0)
        {
            let dx = mouse.lLastX.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let dy = mouse.lLastY.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            emit(PlayerInputEvent::MouseMoveRelative { dx, dy });
        }

        let btn_flags = unsafe { mouse.Anonymous.Anonymous.usButtonFlags } as u32;
        let btn_data = unsafe { mouse.Anonymous.Anonymous.usButtonData } as i16;

        let mut emit_btn = |button: u8, pressed: bool| {
            let mask = 1u8 << button;
            if !pressed && (*hud_captured_buttons & mask) != 0 {
                *hud_captured_buttons &= !mask;
                return;
            }
            emit(PlayerInputEvent::MouseButton { button, pressed });
        };

        if (btn_flags & RI_MOUSE_LEFT_BUTTON_DOWN) != 0 {
            emit_btn(MOUSE_BUTTON_LEFT, true);
        }
        if (btn_flags & RI_MOUSE_LEFT_BUTTON_UP) != 0 {
            emit_btn(MOUSE_BUTTON_LEFT, false);
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_DOWN) != 0 {
            emit_btn(MOUSE_BUTTON_RIGHT, true);
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_UP) != 0 {
            emit_btn(MOUSE_BUTTON_RIGHT, false);
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_DOWN) != 0 {
            emit_btn(MOUSE_BUTTON_MIDDLE, true);
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_UP) != 0 {
            emit_btn(MOUSE_BUTTON_MIDDLE, false);
        }
        if (btn_flags & RI_MOUSE_BUTTON_4_DOWN) != 0 {
            emit_btn(MOUSE_BUTTON_X1, true);
        }
        if (btn_flags & RI_MOUSE_BUTTON_4_UP) != 0 {
            emit_btn(MOUSE_BUTTON_X1, false);
        }
        if (btn_flags & RI_MOUSE_BUTTON_5_DOWN) != 0 {
            emit_btn(MOUSE_BUTTON_X2, true);
        }
        if (btn_flags & RI_MOUSE_BUTTON_5_UP) != 0 {
            emit_btn(MOUSE_BUTTON_X2, false);
        }
        if (btn_flags & RI_MOUSE_WHEEL) != 0 {
            let delta = normalize_wheel_delta(btn_data);
            if delta != 0 {
                emit(PlayerInputEvent::Scroll {
                    vertical: delta,
                    horizontal: 0,
                });
            }
        }
        if (btn_flags & RI_MOUSE_HWHEEL) != 0 {
            let delta = normalize_wheel_delta(btn_data);
            if delta != 0 {
                emit(PlayerInputEvent::Scroll {
                    vertical: 0,
                    horizontal: delta,
                });
            }
        }
    }

    /// Maps an office/absolute client pixel point into a `PlayerInputEvent::MousePosition`
    /// compensating for letterbox/pillarbox margins and DPI via `geometry::map_view_point_to_video`.
    pub(crate) fn map_absolute_mouse(
        client_x: f64,
        client_y: f64,
        client_w: f64,
        client_h: f64,
        video_w: u32,
        video_h: u32,
    ) -> Option<PlayerInputEvent> {
        map_view_point_to_video(client_x, client_y, client_w, client_h, video_w, video_h).map(|pt| {
            PlayerInputEvent::MousePosition {
                x: pt.x,
                y: pt.y,
                ref_width: pt.ref_width,
                ref_height: pt.ref_height,
            }
        })
    }

    /// Flushes `KEY_UP` to the remote host for every currently pressed key/modifier without
    /// tearing down the keyboard hook (used on escape / local chords so held modifiers never
    /// stay stuck on the remote desktop).
    pub(crate) fn release_pressed_keys<F>(&mut self, mut emit: F)
    where
        F: FnMut(PlayerInputEvent),
    {
        for ev in self.key_tracker.release_all_pressed() {
            emit(ev);
        }
    }

    /// Clears all global low-level hook key-up suppression flags atomically so session teardown
    /// or unhooking never leaks suppressed `Q`/`M`/`Z`/`F`/`G` key-up states into later sessions.
    fn reset_all_hook_suppress_flags() {
        HOOK_SUPPRESS_Q_UP.store(false, Ordering::Release);
        HOOK_SUPPRESS_M_UP.store(false, Ordering::Release);
        HOOK_SUPPRESS_Z_UP.store(false, Ordering::Release);
        HOOK_SUPPRESS_F_UP.store(false, Ordering::Release);
        HOOK_SUPPRESS_G_UP.store(false, Ordering::Release);
    }

    /// Releases mouse lock, tears down `WH_KEYBOARD_LL`, and flushes `KEY_UP` for every held key.
    pub(crate) fn release_all_and_unhook<F>(&mut self, mut emit: F)
    where
        F: FnMut(PlayerInputEvent),
    {
        self.set_mouse_lock(false);
        self.sync_keyboard_hook(false);
        Self::reset_all_hook_suppress_flags();
        self.key_tracker.clear_suppressed_ups();
        for ev in self.key_tracker.release_all_pressed() {
            emit(ev);
        }
    }
}

impl Drop for Win32InputManager {
    fn drop(&mut self) {
        self.set_mouse_lock(false);
        self.sync_keyboard_hook(false);
        Self::reset_all_hook_suppress_flags();
        if HOOK_TARGET_HWND.load(Ordering::Acquire) == self.hwnd.0 as isize {
            HOOK_TARGET_HWND.store(0, Ordering::Release);
        }
    }
}

/// Preserves high-resolution wheel deltas (standard Windows `WHEEL_DELTA = 120` per notch).
#[inline]
pub fn normalize_wheel_delta(raw_delta: i16) -> i16 {
    let _ = WHEEL_DELTA;
    raw_delta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_all_hook_suppress_flags_clears_all_five_q_m_z_f_g() {
        HOOK_SUPPRESS_Q_UP.store(true, Ordering::Release);
        HOOK_SUPPRESS_M_UP.store(true, Ordering::Release);
        HOOK_SUPPRESS_Z_UP.store(true, Ordering::Release);
        HOOK_SUPPRESS_F_UP.store(true, Ordering::Release);
        HOOK_SUPPRESS_G_UP.store(true, Ordering::Release);

        let mut mgr = Win32InputManager::new(HWND::default());
        mgr.release_all_and_unhook(|_| {});
        assert!(!HOOK_SUPPRESS_Q_UP.load(Ordering::Acquire));
        assert!(!HOOK_SUPPRESS_M_UP.load(Ordering::Acquire));
        assert!(!HOOK_SUPPRESS_Z_UP.load(Ordering::Acquire));
        assert!(!HOOK_SUPPRESS_F_UP.load(Ordering::Acquire));
        assert!(!HOOK_SUPPRESS_G_UP.load(Ordering::Acquire));

        HOOK_SUPPRESS_F_UP.store(true, Ordering::Release);
        HOOK_SUPPRESS_G_UP.store(true, Ordering::Release);
        drop(mgr);
        assert!(!HOOK_SUPPRESS_F_UP.load(Ordering::Acquire));
        assert!(!HOOK_SUPPRESS_G_UP.load(Ordering::Acquire));
    }
}
