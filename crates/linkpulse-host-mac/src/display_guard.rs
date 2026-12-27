//! Screen lock & clamshell display guard for macOS hosting.
//!
//! Behavior contract (Plan 03 §三):
//! - Screen locked (`CGSSessionScreenIsLocked`) -> returns `DisplayGuardState::ScreenLocked`
//!   (`HostDegradationCode::ScreenLocked`).
//! - Clamshell / 0 active displays -> wakes display via `IOPMAssertionDeclareUserActivity`,
//!   rechecks `CGGetActiveDisplayList`, optionally tries soft-reflected `CGVirtualDisplay`
//!   when opted-in, and if still 0 displays returns `DisplayGuardState::NoActiveDisplay`
//!   (`HostDegradationCode::NoActiveDisplay`).
//! - While active, holds a display-sleep prevention `IOPMAssertion` and releases it cleanly
//!   when remote hosting stops or shuts down.

use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use std::time::Duration;

use linkpulse_proto::{HostDegradationCode, VirtualDisplayCapability};

use crate::native_bridge::MacPlatformAdapter;
use crate::virtual_display::MacVirtualDisplayManager;

const DEFAULT_FALLBACK_VD_WIDTH: u32 = 1920;
const DEFAULT_FALLBACK_VD_HEIGHT: u32 = 1080;
const DEFAULT_FALLBACK_VD_FPS: u32 = 60;

/// Maximum poll iterations after `wake_display()` before declaring `NoActiveDisplay`.
/// Together with [`DEFAULT_WAKE_POLL_INTERVAL`] this waits up to 1.5s for macOS display wake.
pub const DEFAULT_WAKE_POLL_ATTEMPTS: u32 = 15;

/// Interval between `active_display_count()` checks after calling `wake_display()`.
pub const DEFAULT_WAKE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Outcome of inspecting lock state and ensuring at least one active display exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayGuardState {
    Ready {
        active_displays: u32,
        woke_display: bool,
        used_virtual_display: bool,
        virtual_display_id: Option<u32>,
    },
    ScreenLocked,
    NoActiveDisplay,
}

impl DisplayGuardState {
    pub fn degradation_code(&self) -> Option<HostDegradationCode> {
        match self {
            Self::Ready { .. } => None,
            Self::ScreenLocked => Some(HostDegradationCode::ScreenLocked),
            Self::NoActiveDisplay => Some(HostDegradationCode::NoActiveDisplay),
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

/// Guards macOS display availability, wake-on-demand, sleep prevention, and optional virtual display.
pub struct DisplayGuard {
    adapter: Arc<dyn MacPlatformAdapter>,
    virtual_display: MacVirtualDisplayManager,
    sleep_assertion_id: AtomicU32,
    wake_poll_attempts: u32,
    wake_poll_interval: Duration,
}

impl DisplayGuard {
    pub fn new(adapter: Arc<dyn MacPlatformAdapter>, enable_virtual_display_opt_in: bool) -> Self {
        Self::with_wake_poll(
            adapter,
            enable_virtual_display_opt_in,
            DEFAULT_WAKE_POLL_ATTEMPTS,
            DEFAULT_WAKE_POLL_INTERVAL,
        )
    }

    /// Creates a [`DisplayGuard`] with custom post-wake polling parameters (primarily for tests).
    pub fn with_wake_poll(
        adapter: Arc<dyn MacPlatformAdapter>,
        enable_virtual_display_opt_in: bool,
        wake_poll_attempts: u32,
        wake_poll_interval: Duration,
    ) -> Self {
        let virtual_display =
            MacVirtualDisplayManager::new(Arc::clone(&adapter), enable_virtual_display_opt_in);
        Self {
            adapter,
            virtual_display,
            sleep_assertion_id: AtomicU32::new(0),
            wake_poll_attempts,
            wake_poll_interval,
        }
    }

    pub fn virtual_display_capability(&self) -> VirtualDisplayCapability {
        self.virtual_display.capability()
    }

    pub fn active_virtual_display_id(&self) -> Option<u32> {
        self.virtual_display.active_display_id()
    }

    /// Passive read-only inspection (does not wake or allocate power assertions).
    pub fn inspect(&self) -> DisplayGuardState {
        if self.adapter.is_screen_locked() {
            return DisplayGuardState::ScreenLocked;
        }
        let count = self.adapter.active_display_count();
        if count > 0 {
            return DisplayGuardState::Ready {
                active_displays: count,
                woke_display: false,
                used_virtual_display: self.virtual_display.active_display_id().is_some(),
                virtual_display_id: self.virtual_display.active_display_id(),
            };
        }
        if let Some(vd_id) = self.virtual_display.active_display_id() {
            return DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: false,
                used_virtual_display: true,
                virtual_display_id: Some(vd_id),
            };
        }
        DisplayGuardState::NoActiveDisplay
    }

    /// Prepares display readiness (lock check, wake-on-demand with up to 1.5s poll, optional
    /// virtual display) WITHOUT acquiring the `PreventUserIdleDisplaySleep` power assertion yet.
    ///
    /// Call [`acquire_sleep_assertion`](Self::acquire_sleep_assertion) once the streaming
    /// engine has started and configured cleanly, or [`release`](Self::release) on failure.
    pub fn prepare_display_ready(&self) -> DisplayGuardState {
        if let Some(early) = self.check_initial_ready_or_locked() {
            return early;
        }

        // Clamshell / sleeping display: declare IOKit user activity and poll up to 1.5s.
        let woke = self.adapter.wake_display();
        let mut after_wake_count = self.adapter.active_display_count();
        if after_wake_count == 0 {
            for _ in 0..self.wake_poll_attempts {
                if self.adapter.is_screen_locked() {
                    return DisplayGuardState::ScreenLocked;
                }
                if !self.wake_poll_interval.is_zero() {
                    std::thread::sleep(self.wake_poll_interval);
                }
                after_wake_count = self.adapter.active_display_count();
                if after_wake_count > 0 {
                    break;
                }
            }
        }

        self.finalize_after_wake(woke, after_wake_count)
    }

    /// Async variant of [`Self::prepare_display_ready`] using non-blocking `tokio::time::sleep`
    /// during the post-wake display-readiness poll window, WITHOUT acquiring the
    /// `PreventUserIdleDisplaySleep` assertion yet.
    pub async fn prepare_display_ready_async(&self) -> DisplayGuardState {
        if let Some(early) = self.check_initial_ready_or_locked() {
            return early;
        }

        // Clamshell / sleeping display: declare IOKit user activity and poll up to 1.5s.
        let woke = self.adapter.wake_display();
        let mut after_wake_count = self.adapter.active_display_count();
        if after_wake_count == 0 {
            for _ in 0..self.wake_poll_attempts {
                if self.adapter.is_screen_locked() {
                    return DisplayGuardState::ScreenLocked;
                }
                if !self.wake_poll_interval.is_zero() {
                    tokio::time::sleep(self.wake_poll_interval).await;
                }
                after_wake_count = self.adapter.active_display_count();
                if after_wake_count > 0 {
                    break;
                }
            }
        }

        self.finalize_after_wake(woke, after_wake_count)
    }

    /// Acquires the `PreventUserIdleDisplaySleep` IOKit assertion (idempotent).
    pub fn acquire_sleep_assertion(&self) {
        self.ensure_sleep_assertion();
    }

    /// Active guard invoked when starting or maintaining remote host streaming:
    /// 1. Rejects immediately if screen is locked (`ScreenLocked`).
    /// 2. If 0 active displays (clamshell / display asleep), declares user activity to wake
    ///    and polls up to 1.5s (`15 × 100ms`) for displays to come online (returning early
    ///    as soon as an active display is detected).
    /// 3. If still 0 displays and virtual display is opted-in, attempts soft-reflected `CGVirtualDisplay`.
    /// 4. If still 0 displays, returns `NoActiveDisplay`.
    /// 5. Acquires display-sleep prevention assertion while ready.
    pub fn ensure_display_ready(&self) -> DisplayGuardState {
        let state = self.prepare_display_ready();
        if state.is_ready() {
            self.ensure_sleep_assertion();
        }
        state
    }

    /// Async variant of [`Self::ensure_display_ready`] using non-blocking `tokio::time::sleep`
    /// during the post-wake display-readiness poll window.
    pub async fn ensure_display_ready_async(&self) -> DisplayGuardState {
        let state = self.prepare_display_ready_async().await;
        if state.is_ready() {
            self.ensure_sleep_assertion();
        }
        state
    }

    fn check_initial_ready_or_locked(&self) -> Option<DisplayGuardState> {
        if self.adapter.is_screen_locked() {
            return Some(DisplayGuardState::ScreenLocked);
        }

        let initial_count = self.adapter.active_display_count();
        if initial_count > 0 {
            return Some(DisplayGuardState::Ready {
                active_displays: initial_count,
                woke_display: false,
                used_virtual_display: false,
                virtual_display_id: self.virtual_display.active_display_id(),
            });
        }
        None
    }

    fn finalize_after_wake(&self, woke: bool, after_wake_count: u32) -> DisplayGuardState {
        if self.adapter.is_screen_locked() {
            return DisplayGuardState::ScreenLocked;
        }

        if after_wake_count > 0 {
            return DisplayGuardState::Ready {
                active_displays: after_wake_count,
                woke_display: woke,
                used_virtual_display: false,
                virtual_display_id: None,
            };
        }

        // Still 0 displays: try optional soft-reflected CGVirtualDisplay if opted in.
        if let Some(vd_id) = self.virtual_display.ensure_created(
            DEFAULT_FALLBACK_VD_WIDTH,
            DEFAULT_FALLBACK_VD_HEIGHT,
            DEFAULT_FALLBACK_VD_FPS,
            false,
        ) {
            return DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: woke,
                used_virtual_display: true,
                virtual_display_id: Some(vd_id),
            };
        }

        DisplayGuardState::NoActiveDisplay
    }

    fn ensure_sleep_assertion(&self) {
        if self.sleep_assertion_id.load(Ordering::Acquire) != 0 {
            return;
        }
        let id = self
            .adapter
            .create_display_sleep_assertion("LinkPulse remote desktop host active");
        if id != 0 {
            if self
                .sleep_assertion_id
                .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                // Another thread won the race; release our duplicate assertion.
                self.adapter.release_power_assertion(id);
            }
        }
    }

    /// Releases display-sleep prevention assertion, user-activity wake assertion,
    /// and any experimental virtual display.
    pub fn release(&self) {
        let prev = self.sleep_assertion_id.swap(0, Ordering::AcqRel);
        if prev != 0 {
            self.adapter.release_power_assertion(prev);
        }
        self.adapter.release_wake_assertion();
        self.virtual_display.release();
    }
}

impl Drop for DisplayGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32};

    use linkpulse_proto::PermissionKind;

    use super::*;
    use crate::gate::HardwareOsInfo;
    use crate::native_bridge::NativeVirtualDisplay;
    use crate::permissions::PermissionSnapshot;

    struct FakeDisplayAdapter {
        locked: AtomicBool,
        displays: AtomicU32,
        wake_brings_display: bool,
        wake_ready_after_polls: AtomicU32,
        display_count_calls: AtomicU32,
        wake_calls: AtomicU32,
        wake_releases: AtomicU32,
        vd_available: bool,
        vd_succeeds: bool,
        assertions_created: AtomicU32,
        assertions_released: AtomicU32,
    }

    impl FakeDisplayAdapter {
        fn new(locked: bool, displays: u32) -> Self {
            Self {
                locked: AtomicBool::new(locked),
                displays: AtomicU32::new(displays),
                wake_brings_display: false,
                wake_ready_after_polls: AtomicU32::new(0),
                display_count_calls: AtomicU32::new(0),
                wake_calls: AtomicU32::new(0),
                wake_releases: AtomicU32::new(0),
                vd_available: false,
                vd_succeeds: false,
                assertions_created: AtomicU32::new(0),
                assertions_released: AtomicU32::new(0),
            }
        }
    }

    impl MacPlatformAdapter for FakeDisplayAdapter {
        fn probe_system_info(&self) -> HardwareOsInfo {
            HardwareOsInfo {
                arch: "arm64".into(),
                is_arm64: true,
                is_rosetta: false,
                os_major: 26,
                os_minor: 0,
                os_patch: 0,
                chip_brand: Some("Apple M4".into()),
            }
        }
        fn preflight_permissions(&self) -> PermissionSnapshot {
            PermissionSnapshot {
                screen_recording: true,
                accessibility: true,
            }
        }
        fn request_screen_capture(&self) -> bool {
            true
        }
        fn request_accessibility(&self) -> bool {
            true
        }
        fn open_permission_settings(&self, _kind: PermissionKind) -> bool {
            true
        }
        fn is_screen_locked(&self) -> bool {
            self.locked.load(Ordering::Acquire)
        }
        fn active_display_count(&self) -> u32 {
            let calls = self.display_count_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let delayed_target = self.wake_ready_after_polls.load(Ordering::Acquire);
            if delayed_target > 0
                && self.wake_calls.load(Ordering::Acquire) > 0
                && calls >= delayed_target
            {
                self.displays.store(1, Ordering::Release);
            }
            self.displays.load(Ordering::Acquire)
        }
        fn wake_display(&self) -> bool {
            self.wake_calls.fetch_add(1, Ordering::SeqCst);
            if self.wake_brings_display {
                self.displays.store(1, Ordering::Release);
            }
            true
        }
        fn release_wake_assertion(&self) {
            self.wake_releases.fetch_add(1, Ordering::SeqCst);
        }
        fn create_display_sleep_assertion(&self, _reason: &str) -> u32 {
            self.assertions_created.fetch_add(1, Ordering::SeqCst) + 1
        }
        fn release_power_assertion(&self, _assertion_id: u32) {
            self.assertions_released.fetch_add(1, Ordering::SeqCst);
        }
        fn virtual_display_available(&self) -> bool {
            self.vd_available
        }
        fn create_virtual_display(
            &self,
            _w: u32,
            _h: u32,
            _fps: u32,
            _hidpi: bool,
        ) -> Option<NativeVirtualDisplay> {
            if self.vd_succeeds {
                Some(NativeVirtualDisplay::mock(77))
            } else {
                None
            }
        }
    }

    #[test]
    fn screen_locked_returns_screen_locked_error_code() {
        let adapter = Arc::new(FakeDisplayAdapter::new(true, 1));
        let guard = DisplayGuard::new(adapter.clone(), false);
        let state = guard.ensure_display_ready();
        assert_eq!(state, DisplayGuardState::ScreenLocked);
        assert_eq!(state.degradation_code(), Some(HostDegradationCode::ScreenLocked));
        assert_eq!(adapter.wake_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn clamshell_wakes_sleeping_display_successfully() {
        let mut raw = FakeDisplayAdapter::new(false, 0);
        raw.wake_brings_display = true;
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::new(adapter.clone(), false);

        let state = guard.ensure_display_ready();
        assert_eq!(
            state,
            DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: true,
                used_virtual_display: false,
                virtual_display_id: None,
            }
        );
        assert_eq!(adapter.wake_calls.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

        guard.release();
        assert_eq!(adapter.assertions_released.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.wake_releases.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn wake_display_polls_until_display_appears_and_returns_early() {
        assert_eq!(DEFAULT_WAKE_POLL_ATTEMPTS, 15);
        assert_eq!(DEFAULT_WAKE_POLL_INTERVAL, Duration::from_millis(100));

        let raw = FakeDisplayAdapter::new(false, 0);
        // Call 1 = initial check (0), call 2 = immediate post-wake check (0),
        // call 3 = poll 1 (0), call 4 = poll 2 (0), call 5 = poll 3 -> wakes up (1)!
        raw.wake_ready_after_polls.store(5, Ordering::Release);
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::with_wake_poll(
            adapter.clone(),
            false,
            DEFAULT_WAKE_POLL_ATTEMPTS,
            Duration::from_millis(5),
        );

        let state = guard.ensure_display_ready();
        assert_eq!(
            state,
            DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: true,
                used_virtual_display: false,
                virtual_display_id: None,
            }
        );
        assert_eq!(adapter.wake_calls.load(Ordering::SeqCst), 1);
        // Must have stopped polling early right at call 5 instead of exhausting all 15 attempts.
        assert_eq!(adapter.display_count_calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn wake_display_async_polls_and_returns_early() {
        let raw = FakeDisplayAdapter::new(false, 0);
        raw.wake_ready_after_polls.store(4, Ordering::Release);
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::with_wake_poll(
            adapter.clone(),
            false,
            DEFAULT_WAKE_POLL_ATTEMPTS,
            Duration::from_millis(5),
        );

        let state = guard.ensure_display_ready_async().await;
        assert_eq!(
            state,
            DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: true,
                used_virtual_display: false,
                virtual_display_id: None,
            }
        );
        assert_eq!(adapter.display_count_calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn clamshell_uses_opt_in_virtual_display_when_wake_has_zero_physical_screens() {
        let mut raw = FakeDisplayAdapter::new(false, 0);
        raw.vd_available = true;
        raw.vd_succeeds = true;
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::with_wake_poll(
            adapter.clone(),
            true,
            3,
            Duration::from_millis(5),
        );

        let state = guard.ensure_display_ready();
        assert_eq!(
            state,
            DisplayGuardState::Ready {
                active_displays: 1,
                woke_display: true,
                used_virtual_display: true,
                virtual_display_id: Some(77),
            }
        );
        assert_eq!(guard.active_virtual_display_id(), Some(77));
        guard.release();
        assert_eq!(guard.active_virtual_display_id(), None);
    }

    #[test]
    fn clamshell_all_fallbacks_failed_returns_no_active_display() {
        let mut raw = FakeDisplayAdapter::new(false, 0);
        raw.vd_available = true;
        raw.vd_succeeds = false;
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::with_wake_poll(
            adapter.clone(),
            true,
            3,
            Duration::from_millis(5),
        );

        let state = guard.ensure_display_ready();
        assert_eq!(state, DisplayGuardState::NoActiveDisplay);
        assert_eq!(
            state.degradation_code(),
            Some(HostDegradationCode::NoActiveDisplay)
        );
        assert_eq!(adapter.wake_calls.load(Ordering::SeqCst), 1);
        // 1 initial + 1 immediate post-wake + 3 polls = 5 total checks.
        assert_eq!(adapter.display_count_calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn prepare_display_ready_defers_sleep_assertion_until_explicit_acquire() {
        let raw = FakeDisplayAdapter::new(false, 0);
        raw.wake_ready_after_polls.store(3, Ordering::Release);
        let adapter = Arc::new(raw);
        let guard = DisplayGuard::with_wake_poll(
            adapter.clone(),
            false,
            DEFAULT_WAKE_POLL_ATTEMPTS,
            Duration::from_millis(5),
        );

        let state = guard.prepare_display_ready_async().await;
        assert!(state.is_ready());
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 0);

        guard.acquire_sleep_assertion();
        guard.acquire_sleep_assertion(); // idempotent
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

        guard.release();
        assert_eq!(adapter.assertions_released.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.wake_releases.load(Ordering::SeqCst), 1);
    }
}
