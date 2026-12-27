//! Optional soft-reflected `CGVirtualDisplay` manager with automatic circuit breaker.
//!
//! Disabled by default. Only attempted when explicitly opted-in (or during clamshell
//! headless fallback if opted-in). If creation or reflection fails even once, the circuit
//! breaker trips permanently for the process lifetime so host stability is never impacted.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use linkpulse_proto::VirtualDisplayCapability;

use crate::native_bridge::{MacPlatformAdapter, NativeVirtualDisplay};

/// Optional environment variable to opt into experimental `CGVirtualDisplay` soft reflection.
pub const ENABLE_VIRTUAL_DISPLAY_ENV_VAR: &str = "LINKPULSE_MAC_ENABLE_VIRTUAL_DISPLAY";

/// Manages the lifecycle and circuit-breaker state of an optional macOS virtual display.
pub struct MacVirtualDisplayManager {
    adapter: Arc<dyn MacPlatformAdapter>,
    opt_in_enabled: bool,
    circuit_tripped: AtomicBool,
    active: Mutex<Option<NativeVirtualDisplay>>,
}

impl MacVirtualDisplayManager {
    pub fn new(adapter: Arc<dyn MacPlatformAdapter>, opt_in_enabled: bool) -> Self {
        let env_enabled = std::env::var(ENABLE_VIRTUAL_DISPLAY_ENV_VAR)
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
            .unwrap_or(false);
        Self {
            adapter,
            opt_in_enabled: opt_in_enabled || env_enabled,
            circuit_tripped: AtomicBool::new(false),
            active: Mutex::new(None),
        }
    }

    /// Returns whether the user or configuration has opted in to experimental virtual display.
    pub fn is_opt_in_enabled(&self) -> bool {
        self.opt_in_enabled
    }

    /// Returns `true` if the circuit breaker has tripped after a reflection/creation failure.
    pub fn is_circuit_tripped(&self) -> bool {
        self.circuit_tripped.load(Ordering::Acquire)
    }

    /// Reports the advertised [`VirtualDisplayCapability`].
    pub fn capability(&self) -> VirtualDisplayCapability {
        if !self.opt_in_enabled || self.is_circuit_tripped() {
            return VirtualDisplayCapability::Unsupported;
        }
        if self.adapter.virtual_display_available() {
            VirtualDisplayCapability::ExperimentalOptIn
        } else {
            VirtualDisplayCapability::Unsupported
        }
    }

    /// Returns the currently active virtual display ID, if any.
    pub fn active_display_id(&self) -> Option<u32> {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|vd| vd.display_id)
    }

    /// Attempts to create (or reuse) a soft-reflected virtual display.
    ///
    /// Returns `Ok(display_id)` on success, or `None` if disabled, unavailable, or tripped.
    /// Never panics or crashes; trips the circuit breaker immediately on failure.
    pub fn ensure_created(
        &self,
        width: u32,
        height: u32,
        refresh_rate: u32,
        hidpi: bool,
    ) -> Option<u32> {
        if !self.opt_in_enabled || self.is_circuit_tripped() {
            return None;
        }

        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Some(existing.display_id);
        }

        if !self.adapter.virtual_display_available() {
            self.circuit_tripped.store(true, Ordering::Release);
            tracing::warn!(
                "CGVirtualDisplay SPI classes unavailable; tripping virtual display circuit breaker"
            );
            return None;
        }

        match self
            .adapter
            .create_virtual_display(width, height, refresh_rate, hidpi)
        {
            Some(display) => {
                let id = display.display_id;
                tracing::info!(
                    display_id = id,
                    width,
                    height,
                    refresh_rate,
                    hidpi,
                    "Created optional soft-reflected macOS virtual display"
                );
                *guard = Some(display);
                Some(id)
            }
            None => {
                self.circuit_tripped.store(true, Ordering::Release);
                tracing::warn!(
                    "CGVirtualDisplay creation failed; tripping circuit breaker and falling back to physical display"
                );
                None
            }
        }
    }

    /// Destroys any active virtual display handle cleanly.
    pub fn release(&self) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(vdisplay) = guard.take() {
            let id = vdisplay.display_id;
            tracing::info!(
                display_id = id,
                "Releasing macOS virtual display"
            );
            drop(vdisplay);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use linkpulse_proto::PermissionKind;

    use super::*;
    use crate::gate::HardwareOsInfo;
    use crate::permissions::PermissionSnapshot;

    struct MockVdAdapter {
        available: bool,
        succeed_create: bool,
        create_calls: AtomicU32,
    }

    impl MacPlatformAdapter for MockVdAdapter {
        fn probe_system_info(&self) -> HardwareOsInfo {
            HardwareOsInfo {
                arch: "arm64".into(),
                is_arm64: true,
                is_rosetta: false,
                os_major: 26,
                os_minor: 0,
                os_patch: 0,
                chip_brand: Some("Apple M3".into()),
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
            false
        }
        fn active_display_count(&self) -> u32 {
            1
        }
        fn wake_display(&self) -> bool {
            true
        }
        fn create_display_sleep_assertion(&self, _reason: &str) -> u32 {
            1
        }
        fn release_power_assertion(&self, _assertion_id: u32) {}
        fn virtual_display_available(&self) -> bool {
            self.available
        }
        fn create_virtual_display(
            &self,
            _width: u32,
            _height: u32,
            _refresh_rate: u32,
            _hidpi: bool,
        ) -> Option<NativeVirtualDisplay> {
            self.create_calls.fetch_add(1, Ordering::SeqCst);
            if self.succeed_create {
                Some(NativeVirtualDisplay::mock(42))
            } else {
                None
            }
        }
    }

    #[test]
    fn disabled_by_default_never_attempts_creation() {
        let adapter = Arc::new(MockVdAdapter {
            available: true,
            succeed_create: true,
            create_calls: AtomicU32::new(0),
        });
        let mgr = MacVirtualDisplayManager::new(adapter.clone(), false);
        assert_eq!(mgr.capability(), VirtualDisplayCapability::Unsupported);
        assert!(mgr.ensure_created(1920, 1080, 60, false).is_none());
        assert_eq!(adapter.create_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn failure_trips_circuit_breaker_and_prevents_retries() {
        let adapter = Arc::new(MockVdAdapter {
            available: true,
            succeed_create: false,
            create_calls: AtomicU32::new(0),
        });
        let mgr = MacVirtualDisplayManager::new(adapter.clone(), true);
        assert_eq!(mgr.capability(), VirtualDisplayCapability::ExperimentalOptIn);

        assert!(mgr.ensure_created(1920, 1080, 60, false).is_none());
        assert!(mgr.is_circuit_tripped());
        assert_eq!(mgr.capability(), VirtualDisplayCapability::Unsupported);

        // Second attempt must be short-circuited without invoking adapter again.
        assert!(mgr.ensure_created(1920, 1080, 60, false).is_none());
        assert_eq!(adapter.create_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn opt_in_creation_and_release_lifecycle() {
        let adapter = Arc::new(MockVdAdapter {
            available: true,
            succeed_create: true,
            create_calls: AtomicU32::new(0),
        });
        let mgr = MacVirtualDisplayManager::new(adapter.clone(), true);
        assert_eq!(mgr.ensure_created(2560, 1440, 60, true), Some(42));
        assert_eq!(mgr.active_display_id(), Some(42));
        // Repeated call reuses existing virtual display.
        assert_eq!(mgr.ensure_created(2560, 1440, 60, true), Some(42));
        assert_eq!(adapter.create_calls.load(Ordering::SeqCst), 1);

        mgr.release();
        assert_eq!(mgr.active_display_id(), None);
    }
}
