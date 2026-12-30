//! Dedicated MMCSS Render/Pacer thread, bounded decoded GPU frame queue, high-resolution
//! adaptive PTS frame pacer, and dedicated 125 Hz input coalescing dispatch thread (`#14` Phase 5).
//!
//! Architectural invariants:
//! - `RenderPacerThread` exclusively owns `D3d11Renderer` (`IDXGISwapChain1/2`, `RTV`, `HudD2d`,
//!   and planar SRV caches). `Win32UiThread` NEVER invokes `D3d11Renderer::render_and_present`,
//!   `resize`, or `rebuild_after_device_lost`.
//! - `D3d11ContextLock` is acquired ONLY around D3D11 Immediate Context commands and released
//!   strictly BEFORE `WaitForSingleObjectEx(frame_latency_waitable)` and `SwapChain::Present()`.
//! - `RenderPacerThread` NEVER calls synchronous `SendMessageW` on `HWND`, eliminating any
//!   `WM_CLOSE` / `DestroyWindow` join deadlock.
//! - `InputDispatchThread` coalesces continuous mouse motion at 125 Hz (8 ms) off the Win32 UI
//!   thread while flushing pending pointer coordinates strictly BEFORE any discrete button, key,
//!   or scroll event.

use std::collections::VecDeque;
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateEventW, CreateWaitableTimerExW, CreateWaitableTimerW, SetEvent, SetWaitableTimer,
    WaitForMultipleObjects, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS,
};

use crate::sys_windows::d3d11::{
    D3d11Renderer, DecodedVideoFrame, PresentOutcome, SendD3d11Device,
};
use crate::sys_windows::hud_d2d::HudRenderState;
use crate::{PlayerInputEvent, StreamTelemetryMetrics};

/// Maximum decoded GPU frames held in `FramePacerQueue` ahead of `RenderPacerThread`.
/// Paired with `extra_hw_frames = PACER_MAX_OUTSTANDING_FRAMES + 2` (= 5) in `decoder_d3d11va.rs`
/// so FFmpeg's D3D11VA `Texture2DArray` pool never starves while 1 frame is displayed and up to 3
/// decoded frames wait in the pacer queue.
pub(crate) const PACER_MAX_OUTSTANDING_FRAMES: usize = 3;

/// Maximum micro-jitter smoothing wait (4 ms) when a single decoded frame arrives slightly ahead
/// of its smoothed presentation deadline (capped further to `0.25 * frame_interval`).
const MAX_JITTER_SMOOTH_US: u64 = 4_000;
/// Maximum presentation-clock drift slew per frame (±0.5 ms) so minor host/client clock skew
/// tracks smoothly without perceptible cadence jumps.
const MAX_CLOCK_SLEW_US: i64 = 500;
/// Continuous pointer coalescing cadence (125 Hz = 8 ms).
const INPUT_COALESCE_INTERVAL: Duration = Duration::from_millis(8);

// ============================================================================
// EWMA Per-Stage Pipeline Timing Telemetry (UU Remote `#9` parity)
// ============================================================================

/// Lock-free rolling EWMA (alpha = 1/8) per-stage latency telemetry stored in tenths of a ms
/// (`15` = `1.5 ms`), plus real wire bitrate and pacing drop counters.
#[derive(Default)]
pub(crate) struct PipelineTimingAtomics {
    pub decode_ms_tenths: AtomicU32,
    pub queue_ms_tenths: AtomicU32,
    pub render_ms_tenths: AtomicU32,
    pub present_ms_tenths: AtomicU32,
    pub host_proc_ms_tenths: AtomicU32,
    pub rx_bitrate_kbps: AtomicU32,
    pub dropped_pacing_frames: AtomicU64,
}

impl PipelineTimingAtomics {
    #[inline]
    fn update_ewma(slot: &AtomicU32, sample_tenths: u32) {
        let prev = slot.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_tenths
        } else {
            ((prev as u64 * 7 + sample_tenths as u64 + 4) / 8) as u32
        };
        slot.store(next, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_decode_us(&self, decode_us: u32) {
        Self::update_ewma(&self.decode_ms_tenths, (decode_us + 50) / 100);
    }

    #[inline]
    pub(crate) fn record_queue_us(&self, queue_us: u32) {
        Self::update_ewma(&self.queue_ms_tenths, (queue_us + 50) / 100);
    }

    #[inline]
    pub(crate) fn record_render_present_us(&self, render_us: u32, present_us: u32) {
        Self::update_ewma(&self.render_ms_tenths, (render_us + 50) / 100);
        Self::update_ewma(&self.present_ms_tenths, (present_us + 50) / 100);
    }

    #[inline]
    pub(crate) fn record_host_proc_100us(&self, host_100us: u16) {
        if host_100us > 0 {
            Self::update_ewma(&self.host_proc_ms_tenths, host_100us as u32);
        }
    }

    pub(crate) fn snapshot(
        &self,
        rtt_ms: u32,
        fps: u32,
        width: u32,
        height: u32,
    ) -> StreamTelemetryMetrics {
        StreamTelemetryMetrics {
            rtt_ms,
            fps,
            width,
            height,
            rx_bitrate_kbps: self.rx_bitrate_kbps.load(Ordering::Relaxed),
            decode_ms_tenths: self.decode_ms_tenths.load(Ordering::Relaxed),
            queue_ms_tenths: self.queue_ms_tenths.load(Ordering::Relaxed),
            render_ms_tenths: self.render_ms_tenths.load(Ordering::Relaxed),
            present_ms_tenths: self.present_ms_tenths.load(Ordering::Relaxed),
            host_proc_ms_tenths: self.host_proc_ms_tenths.load(Ordering::Relaxed),
        }
    }
}

// ============================================================================
// Bounded Decoded GPU Frame Queue & Adaptive PTS Pacer
// ============================================================================

/// Bounded FIFO queue of already-decoded GPU frames (`cap = PACER_MAX_OUTSTANDING_FRAMES`).
/// On overflow, drops the **oldest** unpresented frame so latency never accumulates and the
/// decode thread is never blocked.
pub(crate) struct FramePacerQueue {
    frames: VecDeque<DecodedVideoFrame>,
    capacity: usize,
    dropped_frames: u64,
}

impl FramePacerQueue {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            frames: VecDeque::with_capacity(cap),
            capacity: cap,
            dropped_frames: 0,
        }
    }

    /// Pushes a decoded frame, dropping the oldest queued frame if at capacity.
    /// Returns `true` if an older frame was dropped.
    pub(crate) fn push(&mut self, frame: DecodedVideoFrame) -> bool {
        let mut dropped = false;
        while self.frames.len() >= self.capacity {
            let _ = self.frames.pop_front();
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            dropped = true;
        }
        self.frames.push_back(frame);
        dropped
    }

    /// Pops the next frame ready for pacing; if backlog exceeds 2 frames, drops older frames down
    /// to the 2nd-newest so latency cannot snowball during transient GPU/OS hiccups.
    pub(crate) fn pop_next_with_backlog_trim(&mut self) -> (Option<DecodedVideoFrame>, usize, u64) {
        let mut trimmed = 0u64;
        while self.frames.len() > 2 {
            let _ = self.frames.pop_front();
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            trimmed += 1;
        }
        let remaining_before_pop = self.frames.len();
        let frame = self.frames.pop_front();
        (frame, remaining_before_pop, trimmed)
    }

    pub(crate) fn clear(&mut self) {
        self.frames.clear();
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    #[allow(dead_code)]
    pub(crate) fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }
}

/// Pure, monotonic PTS-locked presentation pacer computing optional micro-jitter smoothing waits.
pub(crate) struct AdaptiveFramePacer {
    last_pts_us: Option<u64>,
    next_deadline_us: Option<u64>,
    nominal_interval_us: u64,
}

impl AdaptiveFramePacer {
    pub(crate) fn new(target_fps: u32) -> Self {
        let fps = target_fps.clamp(15, 480) as u64;
        Self {
            last_pts_us: None,
            next_deadline_us: None,
            nominal_interval_us: 1_000_000 / fps,
        }
    }

    pub(crate) fn set_target_fps(&mut self, target_fps: u32) {
        if target_fps >= 15 {
            self.nominal_interval_us = 1_000_000 / target_fps.min(480) as u64;
        }
    }

    pub(crate) fn reset(&mut self) {
        self.last_pts_us = None;
        self.next_deadline_us = None;
    }

    /// Computes how many microseconds to wait before presenting a frame arriving at `now_us`.
    ///
    /// - When `queue_depth_before_pop >= 2`, ALWAYS returns `0` (drain backlog immediately).
    /// - When `queue_depth_before_pop == 1` and a frame arrives slightly ahead of its smoothed
    ///   cadence deadline (e.g. Wi-Fi burst clumping), waits at most
    ///   `min(MAX_JITTER_SMOOTH_US, nominal_interval_us / 4)` to smooth micro-jitter without
    ///   adding perceptible input latency.
    pub(crate) fn compute_wait_us(
        &mut self,
        now_us: u64,
        frame_pts_us: u64,
        queue_depth_before_pop: usize,
    ) -> u64 {
        let step_us = match (self.last_pts_us, frame_pts_us) {
            (Some(prev_pts), pts) if pts > prev_pts => {
                let delta = pts - prev_pts;
                if delta >= 2_000 && delta <= 100_000 {
                    delta
                } else {
                    self.nominal_interval_us
                }
            }
            _ => self.nominal_interval_us,
        };
        if frame_pts_us > 0 {
            self.last_pts_us = Some(frame_pts_us);
        }

        let Some(prev_deadline) = self.next_deadline_us else {
            self.next_deadline_us = Some(now_us);
            return 0;
        };

        // Target presentation instant for this frame based on smoothed host cadence.
        let ideal = prev_deadline.saturating_add(step_us);

        // Backlog present (>= 2 frames queued): present immediately and re-anchor clock.
        if queue_depth_before_pop >= 2 {
            self.next_deadline_us = Some(now_us);
            return 0;
        }

        if now_us >= ideal {
            // Frame arrived on time or late; gently slew if only slightly behind, or re-anchor on
            // large idle gap (> 2 frame intervals).
            let late_us = now_us - ideal;
            if late_us > self.nominal_interval_us.saturating_mul(2) {
                self.next_deadline_us = Some(now_us);
            } else {
                let slew = (late_us as i64).min(MAX_CLOCK_SLEW_US) as u64;
                self.next_deadline_us = Some(ideal.saturating_add(slew));
            }
            return 0;
        }

        // Frame arrived early (e.g. second frame of a Wi-Fi burst pair): cap smoothing wait
        // tightly so total added pacing latency never exceeds 4 ms (or 1/4 frame interval).
        let max_smooth = MAX_JITTER_SMOOTH_US.min(self.nominal_interval_us / 4);
        let early_us = ideal - now_us;
        if early_us > self.nominal_interval_us.saturating_mul(2) {
            // Discontinuity / PTS jump -> re-anchor immediately.
            self.next_deadline_us = Some(now_us);
            return 0;
        }
        let wait_us = early_us.min(max_smooth);
        let actual_present = now_us.saturating_add(wait_us);
        // Slew clock toward actual arrival so sustained slightly faster host FPS never drifts.
        let residual = ideal.saturating_sub(actual_present);
        let slew = (residual as i64).min(MAX_CLOCK_SLEW_US) as u64;
        self.next_deadline_us = Some(actual_present.saturating_add(slew));
        wait_us
    }
}

// ============================================================================
// RenderPacerThread Mailbox & Win32 Waitable Objects
// ============================================================================

struct Win32Event(HANDLE);

unsafe impl Send for Win32Event {}
unsafe impl Sync for Win32Event {}

impl Win32Event {
    fn new_auto_reset() -> Option<Self> {
        unsafe { CreateEventW(None, false, false, None) }
            .ok()
            .filter(|h| !h.is_invalid() && !h.0.is_null())
            .map(Self)
    }

    #[inline]
    fn signal(&self) {
        unsafe {
            let _ = SetEvent(self.0);
        }
    }

    #[inline]
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Win32Event {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

struct HighResWaitableTimer(HANDLE);

unsafe impl Send for HighResWaitableTimer {}

impl HighResWaitableTimer {
    fn new() -> Option<Self> {
        let h = unsafe {
            CreateWaitableTimerExW(
                None,
                windows::core::PCWSTR::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS.0,
            )
            .or_else(|_| CreateWaitableTimerW(None, false, windows::core::PCWSTR::null()))
        }
        .ok()?;
        if h.is_invalid() || h.0.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    fn arm_relative_us(&self, delay_us: u64) -> bool {
        // Negative value in 100-nanosecond intervals = relative due time.
        let due_100ns: i64 = -((delay_us.max(1) as i64).saturating_mul(10));
        unsafe { SetWaitableTimer(self.0, &due_100ns, 0, None, None, false).is_ok() }
    }

    #[inline]
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for HighResWaitableTimer {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

/// Dynamic RAII MMCSS registration (`AvSetMmThreadCharacteristicsW("Games")` + `AVRT_PRIORITY_HIGH`).
struct MmcssThreadGuard {
    mmcss_handle: *mut c_void,
    avrt_module: *mut c_void,
    av_revert_fn: Option<unsafe extern "system" fn(*mut c_void) -> i32>,
}

impl MmcssThreadGuard {
    fn enter_games_high() -> Self {
        const AVRT_PRIORITY_HIGH: i32 = 1;
        extern "system" {
            fn LoadLibraryA(lp_lib_file_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
            fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        }

        let mut mmcss_handle = std::ptr::null_mut();
        let mut avrt_module = std::ptr::null_mut();
        let mut av_revert_fn: Option<unsafe extern "system" fn(*mut c_void) -> i32> = None;

        unsafe {
            let hmod = LoadLibraryA(c"avrt.dll".as_ptr());
            if !hmod.is_null() {
                let set_chars_ptr =
                    GetProcAddress(hmod, c"AvSetMmThreadCharacteristicsW".as_ptr());
                let set_prio_ptr = GetProcAddress(hmod, c"AvSetMmThreadPriority".as_ptr());
                let revert_ptr =
                    GetProcAddress(hmod, c"AvRevertMmThreadCharacteristics".as_ptr());
                if !set_chars_ptr.is_null() && !revert_ptr.is_null() {
                    let set_chars: unsafe extern "system" fn(*const u16, *mut u32) -> *mut c_void =
                        std::mem::transmute(set_chars_ptr);
                    let revert: unsafe extern "system" fn(*mut c_void) -> i32 =
                        std::mem::transmute(revert_ptr);
                    let task_name: [u16; 6] = [
                        b'G' as u16,
                        b'a' as u16,
                        b'm' as u16,
                        b'e' as u16,
                        b's' as u16,
                        0,
                    ];
                    let mut task_idx: u32 = 0;
                    let handle = set_chars(task_name.as_ptr(), &mut task_idx);
                    if !handle.is_null() {
                        if !set_prio_ptr.is_null() {
                            let set_prio: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                                std::mem::transmute(set_prio_ptr);
                            let _ = set_prio(handle, AVRT_PRIORITY_HIGH);
                        }
                        mmcss_handle = handle;
                        avrt_module = hmod;
                        av_revert_fn = Some(revert);
                    } else {
                        let _ = FreeLibrary(hmod);
                    }
                } else {
                    let _ = FreeLibrary(hmod);
                }
            }
        }

        Self {
            mmcss_handle,
            avrt_module,
            av_revert_fn,
        }
    }
}

impl Drop for MmcssThreadGuard {
    fn drop(&mut self) {
        extern "system" {
            fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        }
        unsafe {
            if !self.mmcss_handle.is_null() {
                if let Some(revert) = self.av_revert_fn {
                    let _ = revert(self.mmcss_handle);
                }
                self.mmcss_handle = std::ptr::null_mut();
            }
            if !self.avrt_module.is_null() {
                let _ = FreeLibrary(self.avrt_module);
                self.avrt_module = std::ptr::null_mut();
            }
        }
    }
}

/// Coalesced non-blocking UI commands published by `Win32UiThread` for `RenderPacerThread`.
struct UiRenderCommands {
    pending_resize: Option<(u32, u32)>,
    pending_dpi: Option<f32>,
    minimized: bool,
    hud_snapshot: HudRenderState,
    hud_dirty: bool,
    force_redraw: bool,
    clear_decoder_caches: bool,
}

/// Cross-thread mailbox feeding decoded frames and UI state updates to `RenderPacerThread`.
pub(crate) struct RenderMailbox {
    queue: Mutex<FramePacerQueue>,
    ui_cmd: Mutex<UiRenderCommands>,
    shutdown: AtomicBool,
    wakeup: Win32Event,
    pub timings: PipelineTimingAtomics,
}

impl RenderMailbox {
    pub(crate) fn new(initial_hud: HudRenderState) -> Result<Self, crate::NativePlayerError> {
        let wakeup = Win32Event::new_auto_reset().ok_or_else(|| {
            crate::NativePlayerError::InitFailed(
                "CreateEventW failed for RenderPacerThread wakeup".to_string(),
            )
        })?;
        Ok(Self {
            queue: Mutex::new(FramePacerQueue::new(PACER_MAX_OUTSTANDING_FRAMES)),
            ui_cmd: Mutex::new(UiRenderCommands {
                pending_resize: None,
                pending_dpi: None,
                minimized: false,
                hud_snapshot: initial_hud,
                hud_dirty: true,
                force_redraw: true,
                clear_decoder_caches: false,
            }),
            shutdown: AtomicBool::new(false),
            wakeup,
            timings: PipelineTimingAtomics::default(),
        })
    }

    /// Enqueues a newly decoded GPU/CPU frame from `VideoDecodeThread` (non-blocking, drop-oldest).
    pub(crate) fn push_decoded_frame(&self, frame: DecodedVideoFrame) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if frame.host_processing_latency_100us > 0 {
            self.timings
                .record_host_proc_100us(frame.host_processing_latency_100us);
        }
        if let Ok(mut q) = self.queue.lock() {
            if q.push(frame) {
                self.timings
                    .dropped_pacing_frames
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        self.wakeup.signal();
    }

    /// Publishes an updated `HudRenderState` snapshot from `Win32UiThread` (non-blocking).
    pub(crate) fn update_hud(&self, hud: HudRenderState, force_redraw: bool) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut cmd) = self.ui_cmd.lock() {
            cmd.hud_snapshot = hud;
            cmd.hud_dirty = true;
            if force_redraw {
                cmd.force_redraw = true;
            }
        }
        self.wakeup.signal();
    }

    /// Posts a coalesced client resize notification from `WM_SIZE` (non-blocking).
    pub(crate) fn post_resize(&self, width: u32, height: u32, minimized: bool) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut cmd) = self.ui_cmd.lock() {
            cmd.minimized = minimized;
            if !minimized && width > 0 && height > 0 {
                cmd.pending_resize = Some((width, height));
                cmd.force_redraw = true;
            }
        }
        self.wakeup.signal();
    }

    /// Posts a coalesced DPI update from `WM_DPICHANGED` (non-blocking).
    pub(crate) fn post_dpi(&self, dpi: f32) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut cmd) = self.ui_cmd.lock() {
            cmd.pending_dpi = Some(dpi.max(96.0));
            cmd.force_redraw = true;
        }
        self.wakeup.signal();
    }

    /// Requests an immediate repaint (e.g. `WM_PAINT` or fullscreen toggle) without blocking UI.
    pub(crate) fn request_redraw(&self) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut cmd) = self.ui_cmd.lock() {
            cmd.force_redraw = true;
        }
        self.wakeup.signal();
    }

    /// Requests clearing cached decoder SRVs (e.g. on decoder reset).
    #[allow(dead_code)]
    pub(crate) fn request_clear_decoder_caches(&self) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut cmd) = self.ui_cmd.lock() {
            cmd.clear_decoder_caches = true;
        }
        self.wakeup.signal();
    }

    /// Signals `RenderPacerThread` to drain/drop all GPU resources and exit immediately.
    pub(crate) fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.wakeup.signal();
    }
}

/// Owned handle to the dedicated `RenderPacerThread`.
pub(crate) struct RenderPacerHandle {
    mailbox: Arc<RenderMailbox>,
    thread: Option<JoinHandle<()>>,
}

impl RenderPacerHandle {
    /// Spawns `RenderPacerThread` which takes exclusive ownership of `renderer`.
    pub(crate) fn spawn(
        renderer: D3d11Renderer,
        mailbox: Arc<RenderMailbox>,
        active_device: Arc<Mutex<Option<SendD3d11Device>>>,
        device_generation: Arc<AtomicU64>,
        target_fps: u32,
    ) -> Result<Self, crate::NativePlayerError> {
        let loop_mailbox = Arc::clone(&mailbox);
        let handle = thread::Builder::new()
            .name("lp-win-render-pacer".to_string())
            .spawn(move || {
                run_render_pacer_loop(
                    renderer,
                    loop_mailbox,
                    active_device,
                    device_generation,
                    target_fps,
                );
            })
            .map_err(|e| {
                crate::NativePlayerError::InitFailed(format!(
                    "failed to spawn RenderPacerThread: {e}"
                ))
            })?;

        Ok(Self {
            mailbox,
            thread: Some(handle),
        })
    }

    /// Signals shutdown and joins `RenderPacerThread` (guaranteeing every D3D11/DXGI/D2D
    /// object tied to `HWND` has been dropped BEFORE `DestroyWindow` runs).
    pub(crate) fn shutdown_and_join(&mut self) {
        self.mailbox.signal_shutdown();
        if let Some(handle) = self.thread.take() {
            if thread::current().id() != handle.thread().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for RenderPacerHandle {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

fn run_render_pacer_loop(
    mut renderer: D3d11Renderer,
    mailbox: Arc<RenderMailbox>,
    active_device: Arc<Mutex<Option<SendD3d11Device>>>,
    device_generation: Arc<AtomicU64>,
    initial_target_fps: u32,
) {
    let _mmcss_guard = MmcssThreadGuard::enter_games_high();
    let timer = HighResWaitableTimer::new();
    let clock_epoch = Instant::now();
    let mut pacer = AdaptiveFramePacer::new(initial_target_fps);
    let mut current_frame: Option<DecodedVideoFrame> = None;

    while !mailbox.shutdown.load(Ordering::Acquire) {
        // 1. Apply any coalesced UI commands (resize / DPI / HUD snapshot / cache clear).
        let (pending_resize, pending_dpi, minimized, hud_snapshot, hud_dirty, force_redraw, clear_caches) = {
            let Ok(mut cmd) = mailbox.ui_cmd.lock() else {
                break;
            };
            let resize = cmd.pending_resize.take();
            let dpi = cmd.pending_dpi.take();
            let minimized = cmd.minimized;
            let hud_dirty = cmd.hud_dirty;
            cmd.hud_dirty = false;
            let force = cmd.force_redraw;
            cmd.force_redraw = false;
            let clear = cmd.clear_decoder_caches;
            cmd.clear_decoder_caches = false;
            let mut snap = cmd.hud_snapshot.clone();
            // Inject live EWMA pipeline timings directly into the HUD snapshot so stats card
            // reflects real decode/queue/render/present timings even between 1 Hz UI ticks.
            snap.rx_bitrate_kbps = mailbox.timings.rx_bitrate_kbps.load(Ordering::Relaxed);
            snap.decode_ms_tenths = mailbox.timings.decode_ms_tenths.load(Ordering::Relaxed);
            snap.queue_ms_tenths = mailbox.timings.queue_ms_tenths.load(Ordering::Relaxed);
            snap.render_ms_tenths = mailbox.timings.render_ms_tenths.load(Ordering::Relaxed);
            snap.present_ms_tenths = mailbox.timings.present_ms_tenths.load(Ordering::Relaxed);
            snap.host_proc_ms_tenths = mailbox.timings.host_proc_ms_tenths.load(Ordering::Relaxed);
            (resize, dpi, minimized, snap, hud_dirty, force, clear)
        };

        pacer.set_target_fps(hud_snapshot.target_fps);

        if clear_caches {
            current_frame = None;
            renderer.clear_decoder_caches();
        }
        if let Some(dpi) = pending_dpi {
            renderer.set_dpi(dpi);
        }
        if let Some((w, h)) = pending_resize {
            if let Err(err) = renderer.resize(w, h) {
                tracing::warn!("RenderPacerThread D3D11 SwapChain resize failed: {err}");
            }
        }

        // 2. Pop next decoded frame from bounded FramePacerQueue.
        let (next_frame, depth_before_pop, trimmed) = match mailbox.queue.lock() {
            Ok(mut q) => q.pop_next_with_backlog_trim(),
            Err(_) => break,
        };
        if trimmed > 0 {
            mailbox
                .timings
                .dropped_pacing_frames
                .fetch_add(trimmed, Ordering::Relaxed);
        }

        let is_new_video_frame = if let Some(frame) = next_frame {
            // Optional micro-jitter smoothing wait strictly OUTSIDE D3D11ContextLock!
            let now_us = clock_epoch.elapsed().as_micros() as u64;
            let wait_us = pacer.compute_wait_us(now_us, frame.pts_us, depth_before_pop);
            if wait_us >= 300 && !mailbox.shutdown.load(Ordering::Acquire) {
                if let Some(ref t) = timer {
                    if t.arm_relative_us(wait_us) {
                        let handles = [mailbox.wakeup.raw(), t.raw()];
                        unsafe {
                            let _ = WaitForMultipleObjects(&handles, false, 16);
                        }
                    }
                }
            }
            if let Some(done_at) = frame.decode_done_at {
                let q_us = done_at.elapsed().as_micros().min(u32::MAX as u128) as u32;
                mailbox.timings.record_queue_us(q_us);
            }
            current_frame = Some(frame);
            true
        } else {
            false
        };

        if mailbox.shutdown.load(Ordering::Acquire) {
            break;
        }

        // 3. Present when minimized == false and we have a new frame, dirty HUD, or forced redraw.
        if !minimized && (is_new_video_frame || hud_dirty || force_redraw) {
            // Wait on DXGI frame latency waitable handle strictly OUTSIDE D3d11ContextLock.
            renderer.wait_for_frame_latency(16);
            if mailbox.shutdown.load(Ordering::Acquire) {
                break;
            }

            let outcome = renderer.render_and_present(
                current_frame.as_ref(),
                &hud_snapshot,
                is_new_video_frame,
            );
            if is_new_video_frame {
                let (render_us, present_us) = renderer.last_frame_timings_us();
                mailbox
                    .timings
                    .record_render_present_us(render_us, present_us);
            }

            if outcome == PresentOutcome::DeviceResetNeedIdr {
                // Drain/drop all old-device frames BEFORE rebuilding D3D11 so zero old-device
                // textures or AVFrame refs survive across the rebuild!
                current_frame = None;
                if let Ok(mut q) = mailbox.queue.lock() {
                    q.clear();
                }
                if let Ok(mut dev_guard) = active_device.lock() {
                    *dev_guard = None;
                }
                pacer.reset();

                match renderer.rebuild_after_device_lost() {
                    Ok(new_dev) => {
                        let new_gen = renderer.device_generation();
                        if let Ok(mut dev_guard) = active_device.lock() {
                            *dev_guard = Some(new_dev);
                        }
                        device_generation.store(new_gen, Ordering::Release);
                    }
                    Err(err) => {
                        tracing::error!(
                            "RenderPacerThread failed to rebuild D3D11 after device loss: {err}"
                        );
                    }
                }
            }
            // Loop back immediately to check if another frame arrived during Present.
            continue;
        }

        // 4. Park silently until next decoded frame, UI update, or shutdown event.
        let handles = [mailbox.wakeup.raw()];
        let wait_res = unsafe { WaitForMultipleObjects(&handles, false, 100) };
        let _ = wait_res == WAIT_OBJECT_0;
    }

    // Strict shutdown step 4: drain/drop ALL frames and GPU objects on `RenderPacerThread`
    // BEFORE thread exit so `Win32UiThread` can safely call `DestroyWindow(hwnd)` next!
    drop(current_frame);
    if let Ok(mut q) = mailbox.queue.lock() {
        q.clear();
    }
    drop(renderer);
}

// ============================================================================
// Dedicated 125 Hz Input Coalescer & Dispatch Thread
// ============================================================================

/// Pure coalescing state machine for decoupling high-rate Win32 mouse events from ENet I/O.
///
/// Invariants:
/// - Consecutive `MouseMoveRelative` events accumulate into `(rel_dx, rel_dy)` and flush at 125 Hz.
/// - Consecutive `MousePosition` events overwrite a single latest deduped slot and flush at 125 Hz.
/// - Discrete events (`MouseButton`, `Key`, `Scroll`) ALWAYS flush any pending coalesced mouse
///   motion strictly BEFORE the discrete event so clicks land at the exact latest cursor position.
#[derive(Default)]
pub(crate) struct InputCoalescerState {
    pending_rel_dx: i32,
    pending_rel_dy: i32,
    pending_abs: Option<(i16, i16, i16, i16)>,
    last_flushed_abs: Option<(i16, i16, i16, i16)>,
    ordered_queue: VecDeque<PlayerInputEvent>,
    closed: bool,
}

impl InputCoalescerState {
    pub(crate) fn push(&mut self, ev: PlayerInputEvent) -> bool {
        if self.closed {
            return false;
        }
        match ev {
            PlayerInputEvent::MouseMoveRelative { dx, dy } => {
                self.pending_rel_dx = self.pending_rel_dx.saturating_add(dx as i32);
                self.pending_rel_dy = self.pending_rel_dy.saturating_add(dy as i32);
                false
            }
            PlayerInputEvent::MousePosition {
                x,
                y,
                ref_width,
                ref_height,
            } => {
                let candidate = (x, y, ref_width, ref_height);
                // Overwrite or clear any pending B when returning A -> B -> A within one coalescing window.
                self.pending_abs = (self.last_flushed_abs != Some(candidate)).then_some(candidate);
                false
            }
            discrete => {
                // Preserve strict spatial causality: flush pending pointer state BEFORE discrete event.
                self.flush_pending_pointer_into_queue();
                self.ordered_queue.push_back(discrete);
                true
            }
        }
    }

    pub(crate) fn flush_pending_pointer_into_queue(&mut self) {
        while self.pending_rel_dx != 0 || self.pending_rel_dy != 0 {
            let step_x = self.pending_rel_dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let step_y = self.pending_rel_dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            self.pending_rel_dx -= step_x as i32;
            self.pending_rel_dy -= step_y as i32;
            self.ordered_queue.push_back(PlayerInputEvent::MouseMoveRelative {
                dx: step_x,
                dy: step_y,
            });
        }
        if let Some((x, y, ref_width, ref_height)) = self.pending_abs.take() {
            let tuple = (x, y, ref_width, ref_height);
            if self.last_flushed_abs != Some(tuple) {
                self.last_flushed_abs = Some(tuple);
                self.ordered_queue.push_back(PlayerInputEvent::MousePosition {
                    x,
                    y,
                    ref_width,
                    ref_height,
                });
            }
        }
    }

    #[inline]
    pub(crate) fn has_pending_pointer(&self) -> bool {
        self.pending_rel_dx != 0 || self.pending_rel_dy != 0 || self.pending_abs.is_some()
    }

    pub(crate) fn drain_ordered(&mut self, out: &mut Vec<PlayerInputEvent>) {
        out.extend(self.ordered_queue.drain(..));
    }
}

/// Asynchronous 125 Hz input coalescer + dedicated dispatch thread isolating Win32 `WndProc`
/// from Moonlight/ENet locks and network I/O.
pub(crate) struct InputDispatcher {
    state: Arc<(Mutex<InputCoalescerState>, Condvar)>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl InputDispatcher {
    pub(crate) fn spawn(on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>) -> Self {
        let state = Arc::new((Mutex::new(InputCoalescerState::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);

        let handle = thread::Builder::new()
            .name("lp-win-input-dispatch".to_string())
            .spawn(move || {
                let (lock, cv) = &*worker_state;
                let mut batch: Vec<PlayerInputEvent> = Vec::with_capacity(32);
                let mut last_pointer_flush = Instant::now() - INPUT_COALESCE_INTERVAL;

                loop {
                    batch.clear();
                    {
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if !guard.ordered_queue.is_empty() {
                                if guard.has_pending_pointer()
                                    && last_pointer_flush.elapsed() >= INPUT_COALESCE_INTERVAL
                                {
                                    guard.flush_pending_pointer_into_queue();
                                    last_pointer_flush = Instant::now();
                                }
                                guard.drain_ordered(&mut batch);
                                break;
                            }

                            if guard.has_pending_pointer() {
                                let elapsed = last_pointer_flush.elapsed();
                                if elapsed >= INPUT_COALESCE_INTERVAL || guard.closed {
                                    guard.flush_pending_pointer_into_queue();
                                    last_pointer_flush = Instant::now();
                                    guard.drain_ordered(&mut batch);
                                    break;
                                }
                                let remain = INPUT_COALESCE_INTERVAL.saturating_sub(elapsed);
                                let (g, _) = cv
                                    .wait_timeout(guard, remain)
                                    .unwrap_or_else(|e| e.into_inner());
                                guard = g;
                                continue;
                            }

                            if guard.closed {
                                return;
                            }

                            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                    }

                    for ev in batch.drain(..) {
                        on_input(ev);
                    }
                }
            })
            .ok();

        Self {
            state,
            thread: Mutex::new(handle),
        }
    }

    /// Non-blocking enqueue called directly from `WndProc` (nanoseconds, zero network/ENet lock).
    #[inline]
    pub(crate) fn enqueue(&self, ev: PlayerInputEvent) {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let urgent = guard.push(ev);
        // Notify both on urgent discrete events AND when first pointer sample arrives while idle.
        if urgent || guard.has_pending_pointer() {
            cv.notify_one();
        }
    }

    /// Signals the dispatch thread to flush remaining discrete events (e.g. stuck-key release)
    /// and exit cleanly.
    pub(crate) fn shutdown(&self) {
        let (lock, cv) = &*self.state;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            cv.notify_all();
        }
        if let Ok(mut guard) = self.thread.lock() {
            if let Some(handle) = guard.take() {
                if thread::current().id() != handle.thread().id() {
                    let _ = handle.join();
                }
            }
        }
    }
}

impl Drop for InputDispatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys_windows::d3d11::{ColorMatrix, ColorRange, DecodedFrameSource, FramePixelFormat};
    use crate::MOUSE_BUTTON_LEFT;

    fn dummy_frame(pts_us: u64) -> DecodedVideoFrame {
        DecodedVideoFrame {
            width: 64,
            height: 64,
            format: FramePixelFormat::Nv12,
            color_matrix: ColorMatrix::Bt709,
            color_range: ColorRange::Limited,
            source: DecodedFrameSource::CpuPlanes {
                y_plane: vec![0u8; 64 * 64],
                y_stride: 64,
                uv_plane: vec![128u8; 64 * 32],
                uv_stride: 64,
            },
            pts_us,
            host_processing_latency_100us: 0,
            decode_done_at: None,
            device_generation: 0,
            decoder_pool_gen: 1,
        }
    }

    #[test]
    fn frame_pacer_queue_drops_oldest_on_overflow_never_newest() {
        let mut q = FramePacerQueue::new(PACER_MAX_OUTSTANDING_FRAMES);
        assert!(!q.push(dummy_frame(1000)));
        assert!(!q.push(dummy_frame(2000)));
        assert!(!q.push(dummy_frame(3000)));
        // 4th frame drops oldest (1000) and keeps 2000, 3000, 4000.
        assert!(q.push(dummy_frame(4000)));
        assert_eq!(q.len(), 3);
        assert_eq!(q.dropped_frames(), 1);

        // pop_next_with_backlog_trim trims depth > 2 (dropping 2000) and returns 3000.
        let (f, depth, trimmed) = q.pop_next_with_backlog_trim();
        assert_eq!(f.unwrap().pts_us, 3000);
        assert_eq!(depth, 2);
        assert_eq!(trimmed, 1);
        assert_eq!(q.len(), 1);
        let (f2, depth2, trimmed2) = q.pop_next_with_backlog_trim();
        assert_eq!(f2.unwrap().pts_us, 4000);
        assert_eq!(depth2, 1);
        assert_eq!(trimmed2, 0);
    }

    #[test]
    fn adaptive_frame_pacer_smooths_burst_but_never_stalls_backlog() {
        let mut pacer = AdaptiveFramePacer::new(60); // 16_666 us nominal
        // First frame anchors clock -> 0 wait.
        assert_eq!(pacer.compute_wait_us(100_000, 10_000, 1), 0);
        // Frame 2 arrives 500 us after frame 1 (Wi-Fi burst clump) while 16_666 us PTS apart:
        // wait is capped at MAX_JITTER_SMOOTH_US (4_000 us).
        let wait = pacer.compute_wait_us(100_500, 26_666, 1);
        assert!(wait > 0 && wait <= MAX_JITTER_SMOOTH_US);
        // When backlog >= 2 frames, wait MUST be 0 to prevent latency accumulation.
        assert_eq!(pacer.compute_wait_us(105_000, 43_333, 2), 0);
    }

    #[test]
    fn input_coalescer_merges_motion_and_flushes_before_clicks() {
        let mut st = InputCoalescerState::default();
        assert!(!st.push(PlayerInputEvent::MouseMoveRelative { dx: 3, dy: -2 }));
        assert!(!st.push(PlayerInputEvent::MouseMoveRelative { dx: 7, dy: 5 }));
        assert!(st.push(PlayerInputEvent::MouseButton {
            button: MOUSE_BUTTON_LEFT,
            pressed: true,
        }));

        let mut drained = Vec::new();
        st.drain_ordered(&mut drained);
        assert_eq!(
            drained,
            vec![
                PlayerInputEvent::MouseMoveRelative { dx: 10, dy: 3 },
                PlayerInputEvent::MouseButton {
                    button: MOUSE_BUTTON_LEFT,
                    pressed: true,
                },
            ]
        );
    }
}
