//! Platform FFI bindings (`#[cfg(target_os = "macos")]`) and cross-platform injectable
//! `MacPlatformAdapter` trait so all host-controller state machines can run comprehensive
//! unit tests on both macOS and non-macOS hosts.

use linkpulse_proto::PermissionKind;
use tokio::sync::mpsc;

use crate::gate::{HardwareOsInfo, MainDisplayMode};
use crate::permissions::PermissionSnapshot;
use serde::{Deserialize, Serialize};

/// macOS bundle execution metadata (used to verify responsible TCC bundle identity).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacBundleInfo {
    pub running_in_app_bundle: bool,
    pub bundle_id: Option<String>,
    pub executable_path: Option<String>,
}

/// Opaque handle representing a soft-reflected macOS virtual display instance.
#[derive(Debug)]
pub struct NativeVirtualDisplay {
    pub display_id: u32,
    #[cfg(target_os = "macos")]
    raw: *mut ffi::LPMacVirtualDisplayHandle,
}

// SAFETY: `CGVirtualDisplay` handle is destroyed once on `Drop` via `lp_mac_virtual_display_destroy`.
unsafe impl Send for NativeVirtualDisplay {}
unsafe impl Sync for NativeVirtualDisplay {}

impl NativeVirtualDisplay {
    #[cfg(not(target_os = "macos"))]
    #[allow(dead_code)]
    pub(crate) fn mock(display_id: u32) -> Self {
        Self { display_id }
    }

    #[cfg(target_os = "macos")]
    #[allow(dead_code)]
    pub(crate) fn mock(display_id: u32) -> Self {
        Self {
            display_id,
            raw: std::ptr::null_mut(),
        }
    }
}

impl Drop for NativeVirtualDisplay {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            if !self.raw.is_null() {
                unsafe { ffi::lp_mac_virtual_display_destroy(self.raw) };
                self.raw = std::ptr::null_mut();
            }
        }
    }
}

/// RAII handle keeping a macOS `NSDistributedNotificationCenter` screen lock/unlock
/// observer (`com.apple.screenIsLocked` / `com.apple.screenIsUnlocked`) registered until dropped.
pub struct NativeScreenLockObserver {
    #[cfg(target_os = "macos")]
    raw: *mut ffi::LPMacScreenLockObserverHandle,
    #[cfg(target_os = "macos")]
    ctx: *mut mpsc::UnboundedSender<bool>,
    #[cfg(not(target_os = "macos"))]
    _phantom: std::marker::PhantomData<()>,
}

// SAFETY: The native observer handle is invalidated synchronously under an internal mutex
// on `Drop` before freeing the boxed `UnboundedSender<bool>`.
unsafe impl Send for NativeScreenLockObserver {}
unsafe impl Sync for NativeScreenLockObserver {}

impl NativeScreenLockObserver {
    #[allow(dead_code)]
    pub(crate) fn mock() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                raw: std::ptr::null_mut(),
                ctx: std::ptr::null_mut(),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self {
                _phantom: std::marker::PhantomData,
            }
        }
    }
}

impl Drop for NativeScreenLockObserver {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            if !self.raw.is_null() {
                unsafe { ffi::lp_mac_screen_lock_observer_destroy(self.raw) };
                self.raw = std::ptr::null_mut();
            }
            if !self.ctx.is_null() {
                // SAFETY: `lp_mac_screen_lock_observer_destroy` synchronously disabled all
                // callbacks before returning, so no native code can access `self.ctx` again.
                unsafe { drop(Box::from_raw(self.ctx)) };
                self.ctx = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(target_os = "macos")]
extern "C" fn screen_lock_observer_trampoline(is_locked: bool, context: *mut std::ffi::c_void) {
    if context.is_null() {
        return;
    }
    let sender = unsafe { &*(context as *const mpsc::UnboundedSender<bool>) };
    let _ = sender.send(is_locked);
}

/// Injectable platform abstraction over macOS ObjC/CoreGraphics/IOKit APIs.
pub trait MacPlatformAdapter: Send + Sync {
    fn probe_system_info(&self) -> HardwareOsInfo;
    fn probe_bundle_info(&self) -> MacBundleInfo {
        MacBundleInfo::default()
    }
    fn probe_main_display_mode(&self) -> Option<MainDisplayMode> {
        None
    }
    fn preflight_permissions(&self) -> PermissionSnapshot;
    fn request_screen_capture(&self) -> bool;
    fn request_accessibility(&self) -> bool;
    fn open_permission_settings(&self, kind: PermissionKind) -> bool;
    fn is_screen_locked(&self) -> bool;
    fn is_low_power_mode_enabled(&self) -> bool {
        false
    }
    fn active_display_count(&self) -> u32;
    fn wake_display(&self) -> bool;
    fn release_wake_assertion(&self) {}
    fn create_display_sleep_assertion(&self, reason: &str) -> u32;
    fn release_power_assertion(&self, assertion_id: u32);
    fn subscribe_screen_lock_events(
        &self,
        _tx: mpsc::UnboundedSender<bool>,
    ) -> Option<NativeScreenLockObserver> {
        None
    }
    fn virtual_display_available(&self) -> bool;
    fn create_virtual_display(
        &self,
        width: u32,
        height: u32,
        refresh_rate: u32,
        hidpi: bool,
    ) -> Option<NativeVirtualDisplay>;
}

/// Live macOS platform adapter backed by `native/mac_host_bridge.m` on macOS,
/// and returning safe unsupported defaults on non-macOS hosts.
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveMacPlatformAdapter;

impl MacPlatformAdapter for LiveMacPlatformAdapter {
    fn probe_system_info(&self) -> HardwareOsInfo {
        #[cfg(target_os = "macos")]
        {
            let mut raw = ffi::LPMacSystemInfo::default();
            unsafe { ffi::lp_mac_probe_system_info(&mut raw) };
            let brand_end = raw
                .chip_brand
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(raw.chip_brand.len());
            let brand_bytes: Vec<u8> = raw.chip_brand[..brand_end]
                .iter()
                .map(|&c| c as u8)
                .collect();
            let brand = String::from_utf8_lossy(&brand_bytes).trim().to_string();
            let native_arm64 = raw.is_arm64 && !raw.is_rosetta && cfg!(target_arch = "aarch64");
            HardwareOsInfo {
                arch: if raw.is_rosetta {
                    "x86_64".to_string()
                } else if native_arm64 {
                    "arm64".to_string()
                } else {
                    std::env::consts::ARCH.to_string()
                },
                is_arm64: native_arm64,
                is_rosetta: raw.is_rosetta,
                os_major: raw.os_major.max(0) as u32,
                os_minor: raw.os_minor.max(0) as u32,
                os_patch: raw.os_patch.max(0) as u32,
                chip_brand: if brand.is_empty() { None } else { Some(brand) },
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            HardwareOsInfo {
                arch: std::env::consts::ARCH.to_string(),
                is_arm64: false,
                is_rosetta: false,
                os_major: 0,
                os_minor: 0,
                os_patch: 0,
                chip_brand: None,
            }
        }
    }

    fn probe_bundle_info(&self) -> MacBundleInfo {
        #[cfg(target_os = "macos")]
        {
            let mut raw = ffi::LPMacBundleInfo::default();
            unsafe { ffi::lp_mac_probe_bundle_info(&mut raw) };
            let read_cstr = |buf: &[std::ffi::c_char]| -> Option<String> {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let bytes: Vec<u8> = buf[..end].iter().map(|&c| c as u8).collect();
                let s = String::from_utf8_lossy(&bytes).trim().to_string();
                if s.is_empty() { None } else { Some(s) }
            };
            MacBundleInfo {
                running_in_app_bundle: raw.running_in_app_bundle,
                bundle_id: read_cstr(&raw.bundle_id),
                executable_path: read_cstr(&raw.executable_path),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            MacBundleInfo::default()
        }
    }

    fn probe_main_display_mode(&self) -> Option<MainDisplayMode> {
        #[cfg(target_os = "macos")]
        {
            let mut raw = ffi::LPMacDisplayModeInfo::default();
            if unsafe { ffi::lp_mac_probe_main_display_mode(&mut raw) }
                && raw.pixel_width > 0
                && raw.pixel_height > 0
            {
                Some(MainDisplayMode {
                    pixel_width: raw.pixel_width,
                    pixel_height: raw.pixel_height,
                    refresh_hz: crate::gate::normalize_display_refresh_hz(raw.refresh_rate),
                })
            } else {
                None
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    fn preflight_permissions(&self) -> PermissionSnapshot {
        #[cfg(target_os = "macos")]
        {
            PermissionSnapshot {
                screen_recording: unsafe { ffi::lp_mac_preflight_screen_capture() },
                accessibility: unsafe { ffi::lp_mac_preflight_accessibility() },
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            PermissionSnapshot {
                screen_recording: false,
                accessibility: false,
            }
        }
    }

    fn request_screen_capture(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_request_screen_capture() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn request_accessibility(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_request_accessibility() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn open_permission_settings(&self, kind: PermissionKind) -> bool {
        #[cfg(target_os = "macos")]
        {
            let pane = match kind {
                PermissionKind::ScreenRecording => 0u32,
                PermissionKind::Accessibility => 1u32,
                PermissionKind::SystemAudio => 2u32,
                PermissionKind::LocalNetwork => 3u32,
            };
            unsafe { ffi::lp_mac_open_privacy_settings(pane) }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = kind;
            true
        }
    }

    fn is_screen_locked(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_is_screen_locked() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn is_low_power_mode_enabled(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_is_low_power_mode_enabled() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn active_display_count(&self) -> u32 {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_active_display_count() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            0
        }
    }

    fn wake_display(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_wake_display() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn release_wake_assertion(&self) {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_release_wake_assertion() };
        }
    }

    fn create_display_sleep_assertion(&self, reason: &str) -> u32 {
        #[cfg(target_os = "macos")]
        {
            let sanitized = reason.replace('\0', "");
            let Ok(c_reason) = std::ffi::CString::new(sanitized) else {
                return 0;
            };
            unsafe { ffi::lp_mac_create_display_sleep_assertion(c_reason.as_ptr()) }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = reason;
            0
        }
    }

    fn release_power_assertion(&self, assertion_id: u32) {
        #[cfg(target_os = "macos")]
        {
            if assertion_id != 0 {
                unsafe { ffi::lp_mac_release_power_assertion(assertion_id) };
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = assertion_id;
        }
    }

    fn subscribe_screen_lock_events(
        &self,
        tx: mpsc::UnboundedSender<bool>,
    ) -> Option<NativeScreenLockObserver> {
        #[cfg(target_os = "macos")]
        {
            let ctx = Box::into_raw(Box::new(tx));
            let raw = unsafe {
                ffi::lp_mac_screen_lock_observer_create(
                    screen_lock_observer_trampoline,
                    ctx as *mut std::ffi::c_void,
                )
            };
            if raw.is_null() {
                unsafe { drop(Box::from_raw(ctx)) };
                return None;
            }
            Some(NativeScreenLockObserver { raw, ctx })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = tx;
            None
        }
    }

    fn virtual_display_available(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { ffi::lp_mac_virtual_display_is_available() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn create_virtual_display(
        &self,
        width: u32,
        height: u32,
        refresh_rate: u32,
        hidpi: bool,
    ) -> Option<NativeVirtualDisplay> {
        #[cfg(target_os = "macos")]
        {
            let mut display_id = 0u32;
            let raw = unsafe {
                ffi::lp_mac_virtual_display_create(
                    width,
                    height,
                    refresh_rate,
                    hidpi,
                    &mut display_id,
                )
            };
            if raw.is_null() || display_id == 0 {
                if !raw.is_null() {
                    unsafe { ffi::lp_mac_virtual_display_destroy(raw) };
                }
                return None;
            }
            Some(NativeVirtualDisplay { display_id, raw })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (width, height, refresh_rate, hidpi);
            None
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod ffi {
    use std::ffi::{c_char, c_void};

    #[repr(C)]
    pub(crate) struct LPMacSystemInfo {
        pub is_arm64: bool,
        pub is_rosetta: bool,
        pub os_major: i32,
        pub os_minor: i32,
        pub os_patch: i32,
        pub chip_brand: [c_char; 128],
    }

    impl Default for LPMacSystemInfo {
        fn default() -> Self {
            Self {
                is_arm64: false,
                is_rosetta: false,
                os_major: 0,
                os_minor: 0,
                os_patch: 0,
                chip_brand: [0; 128],
            }
        }
    }

    #[repr(C)]
    pub(crate) struct LPMacBundleInfo {
        pub running_in_app_bundle: bool,
        pub bundle_id: [c_char; 256],
        pub executable_path: [c_char; 1024],
    }

    impl Default for LPMacBundleInfo {
        fn default() -> Self {
            Self {
                running_in_app_bundle: false,
                bundle_id: [0; 256],
                executable_path: [0; 1024],
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct LPMacDisplayModeInfo {
        pub pixel_width: u32,
        pub pixel_height: u32,
        pub refresh_rate: f64,
    }

    #[repr(C)]
    pub(crate) struct LPMacVirtualDisplayHandle {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub(crate) struct LPMacScreenLockObserverHandle {
        _private: [u8; 0],
    }

    pub(crate) type LPMacScreenLockCallback = extern "C" fn(bool, *mut c_void);

    extern "C" {
        pub(crate) fn lp_mac_probe_system_info(out_info: *mut LPMacSystemInfo);
        pub(crate) fn lp_mac_probe_bundle_info(out_info: *mut LPMacBundleInfo);
        pub(crate) fn lp_mac_probe_main_display_mode(out_info: *mut LPMacDisplayModeInfo) -> bool;
        pub(crate) fn lp_mac_preflight_screen_capture() -> bool;
        pub(crate) fn lp_mac_request_screen_capture() -> bool;
        pub(crate) fn lp_mac_preflight_accessibility() -> bool;
        pub(crate) fn lp_mac_request_accessibility() -> bool;
        pub(crate) fn lp_mac_open_privacy_settings(pane: u32) -> bool;
        pub(crate) fn lp_mac_is_screen_locked() -> bool;
        pub(crate) fn lp_mac_is_low_power_mode_enabled() -> bool;
        pub(crate) fn lp_mac_active_display_count() -> u32;
        pub(crate) fn lp_mac_wake_display() -> bool;
        pub(crate) fn lp_mac_release_wake_assertion();
        pub(crate) fn lp_mac_create_display_sleep_assertion(reason: *const c_char) -> u32;
        pub(crate) fn lp_mac_release_power_assertion(assertion_id: u32);
        pub(crate) fn lp_mac_screen_lock_observer_create(
            callback: LPMacScreenLockCallback,
            context: *mut c_void,
        ) -> *mut LPMacScreenLockObserverHandle;
        pub(crate) fn lp_mac_screen_lock_observer_destroy(
            handle: *mut LPMacScreenLockObserverHandle,
        );
        pub(crate) fn lp_mac_virtual_display_is_available() -> bool;
        pub(crate) fn lp_mac_virtual_display_create(
            width: u32,
            height: u32,
            refresh_rate: u32,
            hidpi: bool,
            out_display_id: *mut u32,
        ) -> *mut LPMacVirtualDisplayHandle;
        pub(crate) fn lp_mac_virtual_display_destroy(handle: *mut LPMacVirtualDisplayHandle);
        pub(crate) fn lp_mac_keychain_get(
            service: *const c_char,
            account: *const c_char,
            out_data: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32;
        pub(crate) fn lp_mac_keychain_set(
            service: *const c_char,
            account: *const c_char,
            data: *const u8,
            len: usize,
        ) -> i32;
        pub(crate) fn lp_mac_keychain_delete(
            service: *const c_char,
            account: *const c_char,
        ) -> i32;
        pub(crate) fn lp_mac_free_buffer(ptr: *mut u8);
    }
}
