//! Apple Silicon (M1+, `arm64`) + macOS 25/26+ baseline gate.
//!
//! Machines below baseline (Intel `x86_64` Macs, Rosetta 2 translated processes, or macOS < 25
//! unless dev-overridden via `LINKPULSE_MAC_HOST_MIN_MAJOR=15`) automatically degrade to
//! `ControllerOnlyFallback` with `HostDegradationCode::UnsupportedHardwareOrOs`: zero prompts,
//! zero engine child process.

use chrono::Utc;
use linkpulse_proto::{
    AudioCaptureMode, HostCapabilities, HostDegradationCode, HostRuntimeStatus, HostSupportLevel,
    VideoCodec, VirtualDisplayCapability, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT, DEFAULT_LINKPULSE_RTSP_PORT,
    HOST_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::native_bridge::{LiveMacPlatformAdapter, MacPlatformAdapter};

/// Production macOS major version threshold (`25`), kept strictly aligned with
/// `apps/desktop/src-tauri/tauri.macos.conf.json` (`"minimumSystemVersion": "25.0"`).
///
/// ## Version mapping (Darwin 25 vs macOS 26 Tahoe Marketing version)
/// - Apple skipped marketing numbers `16..=25` when adopting year-based numbering at WWDC 2025:
///   - **macOS 15 Sequoia**: Marketing `15.x` (`NSProcessInfo.operatingSystemVersion.majorVersion == 15`), Darwin kernel `24.x`
///   - **macOS 26 Tahoe**: Marketing `26.x` (`NSProcessInfo.operatingSystemVersion.majorVersion == 26`), Darwin kernel `25.x`
/// - `gate.rs` reads `NSProcessInfo.operatingSystemVersion.majorVersion` (Marketing version), and
///   Tauri's `bundle.macOS.minimumSystemVersion` emits `Info.plist` `LSMinimumSystemVersion = "25.0"`.
/// - Because no shipping macOS marketing release uses `25.x`, setting both thresholds to `25` / `"25.0"`:
///   1. Rejects macOS 15 Sequoia (`15.x`, Darwin 24) and all older versions by default;
///   2. Accepts macOS 26 Tahoe (`26.0+`, Darwin `25.0+`) and newer (`27+`) on real Apple releases;
///   3. Keeps `gate.rs` and `tauri.macos.conf.json` numerically aligned (`25` <-> `"25.0"`).
/// - **Test / dev override conditions**:
///   - `LINKPULSE_MAC_HOST_MIN_MAJOR=15` lowers only the runtime gate for Sequoia 15 dev/CI
///     (`cargo test` on GitHub Actions `macos-15` runners runs directly without LaunchServices
///     enforcing `LSMinimumSystemVersion`).
///   - `LINKPULSE_MAC_HOST_MIN_MAJOR=26` tightens the runtime gate strictly to Marketing major `26`.
pub const DEFAULT_MIN_MACOS_MAJOR: u32 = 25;

/// Canonical Tauri `bundle.macOS.minimumSystemVersion` string paired with [`DEFAULT_MIN_MACOS_MAJOR`].
pub const TAURI_MIN_MACOS_SYSTEM_VERSION: &str = "25.0";

/// Darwin kernel major version for macOS 26 Tahoe (`uname -r` -> `25.x`).
pub const MACOS_TAHOE_DARWIN_MAJOR: u32 = 25;

/// Apple marketing major version for macOS 26 Tahoe (`NSProcessInfo.operatingSystemVersion.majorVersion == 26`).
pub const MACOS_TAHOE_MARKETING_MAJOR: u32 = 26;

/// Development override environment variable (e.g. `LINKPULSE_MAC_HOST_MIN_MAJOR=15` for Sequoia 15).
pub const MIN_MAJOR_ENV_VAR: &str = "LINKPULSE_MAC_HOST_MIN_MAJOR";

/// Safe fallback display dimensions and refresh rate when no active main display mode can be probed.
pub const DEFAULT_FALLBACK_MAX_WIDTH: u32 = 3840;
pub const DEFAULT_FALLBACK_MAX_HEIGHT: u32 = 2160;
pub const DEFAULT_FALLBACK_MAX_FPS: u32 = 60;

/// Native physical pixel dimensions and refresh rate of the macOS main display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainDisplayMode {
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub refresh_hz: u32,
}

/// Normalizes a raw CoreGraphics `CGDisplayModeGetRefreshRate` value into a positive integer Hz.
/// Built-in Retina LCD panels (such as 60 Hz MacBook Air displays) often report `0.0`;
/// falls back safely to `60` Hz instead of over-reporting `120` Hz.
pub fn normalize_display_refresh_hz(raw_hz: f64) -> u32 {
    if !raw_hz.is_finite() || raw_hz <= 0.0 {
        return DEFAULT_FALLBACK_MAX_FPS;
    }
    let rounded = raw_hz.round();
    if rounded < 1.0 {
        DEFAULT_FALLBACK_MAX_FPS
    } else {
        (rounded as u32).clamp(24, 480)
    }
}

/// Probes the live main display's physical pixel resolution and refresh rate.
pub fn probe_current_main_display() -> Option<MainDisplayMode> {
    let adapter = LiveMacPlatformAdapter;
    adapter.probe_main_display_mode()
}

/// Snapshot of hardware architecture and macOS version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareOsInfo {
    pub arch: String,
    pub is_arm64: bool,
    #[serde(default)]
    pub is_rosetta: bool,
    pub os_major: u32,
    pub os_minor: u32,
    pub os_patch: u32,
    #[serde(default)]
    pub chip_brand: Option<String>,
}

impl HardwareOsInfo {
    pub fn os_version_string(&self) -> String {
        format!("{}.{}.{}", self.os_major, self.os_minor, self.os_patch)
    }
}

/// Result of evaluating the M1+ & macOS 25/26+ host eligibility gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostGateDecision {
    Eligible {
        info: HardwareOsInfo,
        min_major_required: u32,
        dev_override_active: bool,
    },
    ControllerOnlyFallback {
        info: HardwareOsInfo,
        min_major_required: u32,
        reason: String,
    },
}

impl HostGateDecision {
    pub fn is_eligible(&self) -> bool {
        matches!(self, Self::Eligible { .. })
    }

    pub fn hardware_info(&self) -> &HardwareOsInfo {
        match self {
            Self::Eligible { info, .. } | Self::ControllerOnlyFallback { info, .. } => info,
        }
    }

    /// Builds a `ControllerOnlyFallback` [`HostRuntimeStatus`] when the gate rejects hosting.
    pub fn to_fallback_status(&self) -> HostRuntimeStatus {
        let (info, reason) = match self {
            Self::ControllerOnlyFallback { info, reason, .. } => (info, reason.clone()),
            Self::Eligible { info, .. } => (
                info,
                "当前设备支持 macOS 被控模式，但尚未启用".to_string(),
            ),
        };

        let mut capabilities = HostCapabilities::default();
        capabilities.contract_version = HOST_CONTRACT_VERSION;
        capabilities.support_level = HostSupportLevel::ControllerOnlyFallback;
        capabilities.gpu_adapter = info.chip_brand.clone();

        HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::ControllerOnlyFallback,
            allow_remote: false,
            engine_installed: false,
            engine_running: false,
            view_only_enforced: false,
            low_power_mode_enabled: false,
            active_sessions: 0,
            host_spki_sha256: None,
            degradation: Some(HostDegradationCode::UnsupportedHardwareOrOs),
            missing_permissions: Vec::new(),
            capabilities,
            summary: reason,
            updated_at: Utc::now(),
        }
    }
}

/// Resolves the effective minimum macOS major version `(min_major, is_dev_override)`.
pub fn effective_min_major(explicit_override: Option<u32>) -> (u32, bool) {
    if let Some(val) = explicit_override {
        return (val, val != DEFAULT_MIN_MACOS_MAJOR);
    }
    if let Ok(raw) = std::env::var(MIN_MAJOR_ENV_VAR) {
        if let Ok(parsed) = raw.trim().parse::<u32>() {
            if parsed > 0 {
                return (parsed, parsed != DEFAULT_MIN_MACOS_MAJOR);
            }
        }
    }
    (DEFAULT_MIN_MACOS_MAJOR, false)
}

/// Evaluates whether the given hardware/OS tuple meets the Apple Silicon + macOS major threshold.
pub fn evaluate_gate(
    info: &HardwareOsInfo,
    min_major: u32,
    dev_override_active: bool,
) -> HostGateDecision {
    if info.is_rosetta {
        return HostGateDecision::ControllerOnlyFallback {
            info: info.clone(),
            min_major_required: min_major,
            reason: "检测到当前进程正通过 Rosetta 2 转译运行（sysctl.proc_translated=1），请运行原生 Apple Silicon (arm64) 版本以启用 macOS 被控模式".to_string(),
        };
    }

    let arch_ok = info.is_arm64 && (info.arch == "arm64" || info.arch == "aarch64");
    if !arch_ok {
        let reason = if info.is_arm64 {
            format!(
                "检测到当前进程架构为 {}（疑似通过 Rosetta 2 转译运行），请运行原生 Apple Silicon (arm64) 版本以启用 macOS 被控模式",
                info.arch
            )
        } else {
            format!(
                "当前设备架构为 {}（非 Apple Silicon M1+），已自动降级为仅主控模式",
                info.arch
            )
        };
        return HostGateDecision::ControllerOnlyFallback {
            info: info.clone(),
            min_major_required: min_major,
            reason,
        };
    }

    if info.os_major < min_major {
        return HostGateDecision::ControllerOnlyFallback {
            info: info.clone(),
            min_major_required: min_major,
            reason: format!(
                "当前 macOS 版本为 {}（被控需要 macOS {}+），已自动降级为仅主控模式",
                info.os_version_string(),
                min_major
            ),
        };
    }

    HostGateDecision::Eligible {
        info: info.clone(),
        min_major_required: min_major,
        dev_override_active,
    }
}

/// Probes the live machine and evaluates the host eligibility gate.
pub fn evaluate_current_host(explicit_min_major: Option<u32>) -> HostGateDecision {
    let adapter = LiveMacPlatformAdapter;
    evaluate_with_adapter(&adapter, explicit_min_major)
}

/// Evaluates the host gate using an injectable [`MacPlatformAdapter`].
pub fn evaluate_with_adapter(
    adapter: &dyn MacPlatformAdapter,
    explicit_min_major: Option<u32>,
) -> HostGateDecision {
    let info = adapter.probe_system_info();
    let (min_major, dev_override) = effective_min_major(explicit_min_major);
    evaluate_gate(&info, min_major, dev_override)
}

/// Constructs [`HostCapabilities`] for an eligible Apple Silicon (M1+) macOS host
/// using the probed physical main display mode when available.
///
/// AV1 / 4:4:4 encode requests are silently downgraded to hardware VideoToolbox HEVC 4:2:0.
pub fn build_apple_silicon_capabilities_with_display(
    info: &HardwareOsInfo,
    display_mode: Option<MainDisplayMode>,
    support_level: HostSupportLevel,
    audio_capture: AudioCaptureMode,
    virtual_display: VirtualDisplayCapability,
) -> HostCapabilities {
    let (max_width, max_height, max_fps) = match display_mode {
        Some(mode) if mode.pixel_width > 0 && mode.pixel_height > 0 => (
            mode.pixel_width,
            mode.pixel_height,
            if mode.refresh_hz > 0 {
                mode.refresh_hz
            } else {
                DEFAULT_FALLBACK_MAX_FPS
            },
        ),
        _ => (
            DEFAULT_FALLBACK_MAX_WIDTH,
            DEFAULT_FALLBACK_MAX_HEIGHT,
            DEFAULT_FALLBACK_MAX_FPS,
        ),
    };

    HostCapabilities {
        contract_version: HOST_CONTRACT_VERSION,
        support_level,
        virtual_display,
        audio_capture,
        codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
        supports_hevc_10bit: true,
        supports_av1: false,
        supports_yuv444: false,
        supports_sas: false,
        supports_per_client_virtual_display: matches!(
            virtual_display,
            VirtualDisplayCapability::ExperimentalOptIn
        ),
        max_width,
        max_height,
        max_fps,
        stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
        stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
        rtsp_port: DEFAULT_LINKPULSE_RTSP_PORT,
        gpu_adapter: info
            .chip_brand
            .clone()
            .or_else(|| Some("Apple Silicon".to_string())),
        media_spki_sha256: None,
        tools: Default::default(),
    }
}

/// Constructs [`HostCapabilities`] for an eligible Apple Silicon (M1+) macOS host
/// using safe conservative display fallback bounds (`60` Hz) when no live display probe is supplied.
pub fn build_apple_silicon_capabilities(
    info: &HardwareOsInfo,
    support_level: HostSupportLevel,
    audio_capture: AudioCaptureMode,
    virtual_display: VirtualDisplayCapability,
) -> HostCapabilities {
    build_apple_silicon_capabilities_with_display(
        info,
        None,
        support_level,
        audio_capture,
        virtual_display,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info_ver(
        arch: &str,
        is_arm64: bool,
        os_major: u32,
        os_minor: u32,
        brand: Option<&str>,
    ) -> HardwareOsInfo {
        HardwareOsInfo {
            arch: arch.to_string(),
            is_arm64,
            is_rosetta: false,
            os_major,
            os_minor,
            os_patch: 0,
            chip_brand: brand.map(str::to_string),
        }
    }

    fn info(arch: &str, is_arm64: bool, os_major: u32, brand: Option<&str>) -> HardwareOsInfo {
        info_ver(arch, is_arm64, os_major, 0, brand)
    }

    #[test]
    fn apple_silicon_macos_25_26_and_27_pass_default_gate() {
        for major in [25, 26, 27] {
            let hw = info("arm64", true, major, Some("Apple M4 Pro"));
            let decision = evaluate_gate(&hw, DEFAULT_MIN_MACOS_MAJOR, false);
            assert!(decision.is_eligible(), "macOS {major} must pass default gate");
        }

        let hw = info("arm64", true, 26, Some("Apple M4 Pro"));
        let caps = build_apple_silicon_capabilities_with_display(
            &hw,
            Some(MainDisplayMode {
                pixel_width: 3456,
                pixel_height: 2234,
                refresh_hz: 120,
            }),
            HostSupportLevel::FullHost,
            AudioCaptureMode::CoreAudioProcessTap,
            VirtualDisplayCapability::Unsupported,
        );
        assert_eq!(caps.contract_version, HOST_CONTRACT_VERSION);
        assert_eq!(caps.stream_http_port, 48189);
        assert_eq!(caps.stream_https_port, 48184);
        assert_eq!(caps.lan_ctrl_port, 48191);
        assert_eq!(caps.rtsp_port, 48210);
        assert_eq!(caps.max_width, 3456);
        assert_eq!(caps.max_height, 2234);
        assert_eq!(caps.max_fps, 120);
        assert!(caps.supports_hevc_10bit);
        assert!(!caps.supports_av1);
        assert!(!caps.supports_yuv444);
        assert!(!caps.supports_sas);
        assert_eq!(caps.gpu_adapter.as_deref(), Some("Apple M4 Pro"));
    }

    #[test]
    fn apple_silicon_macos_15_and_14_rejected_by_default_but_allowed_with_dev_override() {
        for (major, minor) in [(15, 0), (14, 7), (14, 0), (13, 6)] {
            let hw = info_ver("arm64", true, major, minor, Some("Apple M3"));
            let default_decision = evaluate_gate(&hw, DEFAULT_MIN_MACOS_MAJOR, false);
            assert!(
                !default_decision.is_eligible(),
                "macOS {major}.{minor} should fall back under default 25+ gate"
            );
            let status = default_decision.to_fallback_status();
            assert_eq!(status.support_level, HostSupportLevel::ControllerOnlyFallback);
            assert_eq!(
                status.degradation,
                Some(HostDegradationCode::UnsupportedHardwareOrOs)
            );
            assert!(!status.allow_remote);
            assert!(!status.engine_running);
        }

        // Explicit downward dev override allows macOS 15 Sequoia.
        let hw_15 = info("arm64", true, 15, Some("Apple M3"));
        let override_15 = evaluate_gate(&hw_15, 15, true);
        assert!(matches!(
            override_15,
            HostGateDecision::Eligible {
                min_major_required: 15,
                dev_override_active: true,
                ..
            }
        ));

        // Explicit upward override (e.g. 26) rejects macOS 25.
        let hw_25 = info("arm64", true, 25, Some("Apple M2"));
        assert!(!evaluate_gate(&hw_25, 26, true).is_eligible());
    }

    #[test]
    fn capabilities_use_real_display_limits_and_never_overreport_60hz_as_120hz() {
        let hw = info("arm64", true, 15, Some("Apple M2"));
        let air_caps = build_apple_silicon_capabilities_with_display(
            &hw,
            Some(MainDisplayMode {
                pixel_width: 2560,
                pixel_height: 1664,
                refresh_hz: 60,
            }),
            HostSupportLevel::FullHost,
            AudioCaptureMode::CoreAudioProcessTap,
            VirtualDisplayCapability::Unsupported,
        );
        assert_eq!(air_caps.max_width, 2560);
        assert_eq!(air_caps.max_height, 1664);
        assert_eq!(air_caps.max_fps, 60);

        // Without live display probe, fallback is safely 60 Hz rather than hardcoded 120 Hz.
        let fallback_caps = build_apple_silicon_capabilities(
            &hw,
            HostSupportLevel::FullHost,
            AudioCaptureMode::CoreAudioProcessTap,
            VirtualDisplayCapability::Unsupported,
        );
        assert_eq!(fallback_caps.max_fps, 60);
    }

    #[test]
    fn normalize_display_refresh_rate_handles_zero_fractional_and_high_refresh() {
        assert_eq!(normalize_display_refresh_hz(0.0), 60);
        assert_eq!(normalize_display_refresh_hz(-1.0), 60);
        assert_eq!(normalize_display_refresh_hz(f64::NAN), 60);
        assert_eq!(normalize_display_refresh_hz(f64::INFINITY), 60);
        assert_eq!(normalize_display_refresh_hz(59.94), 60);
        assert_eq!(normalize_display_refresh_hz(60.0), 60);
        assert_eq!(normalize_display_refresh_hz(119.88), 120);
        assert_eq!(normalize_display_refresh_hz(120.0), 120);
        assert_eq!(normalize_display_refresh_hz(144.0), 144);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_main_display_probe_returns_sane_values_when_display_present() {
        if let Some(mode) = probe_current_main_display() {
            assert!(mode.pixel_width > 0);
            assert!(mode.pixel_height > 0);
            assert!((24..=480).contains(&mode.refresh_hz));
        }
    }

    #[test]
    fn intel_mac_always_falls_back_even_on_macos_26() {
        let hw = info("x86_64", false, 26, Some("Intel Core i9"));
        let decision = evaluate_gate(&hw, 15, true);
        assert!(!decision.is_eligible());
        let status = decision.to_fallback_status();
        assert_eq!(status.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(
            status.degradation,
            Some(HostDegradationCode::UnsupportedHardwareOrOs)
        );
        assert!(status.summary.contains("x86_64"));
    }

    #[test]
    fn rosetta_mismatched_arch_rejected() {
        // Running x86_64 slice under Rosetta on Apple Silicon should not host.
        let hw = info("x86_64", true, 26, Some("Apple M2"));
        let decision = evaluate_gate(&hw, DEFAULT_MIN_MACOS_MAJOR, false);
        assert!(!decision.is_eligible());
        let status = decision.to_fallback_status();
        assert_eq!(status.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(
            status.degradation,
            Some(HostDegradationCode::UnsupportedHardwareOrOs)
        );
        assert!(status.summary.contains("arm64"));
    }

    #[test]
    fn rosetta_proc_translated_rejected_with_native_arm64_guidance() {
        // Under Rosetta 2, hw.optional.arm64 still returns 1, so sysctl.proc_translated == 1
        // MUST reject hosting even if other fields look like Apple Silicon + macOS 26.
        let mut hw = info("arm64", true, 26, Some("Apple M3 Max"));
        hw.is_rosetta = true;
        let decision = evaluate_gate(&hw, DEFAULT_MIN_MACOS_MAJOR, false);
        assert!(!decision.is_eligible());
        let status = decision.to_fallback_status();
        assert_eq!(status.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(
            status.degradation,
            Some(HostDegradationCode::UnsupportedHardwareOrOs)
        );
        assert!(status.summary.contains("Rosetta 2"));
        assert!(status.summary.contains("arm64"));
    }

    #[test]
    fn default_min_macos_major_is_25() {
        assert_eq!(DEFAULT_MIN_MACOS_MAJOR, 25);
    }

    #[test]
    fn gate_threshold_aligns_with_tauri_macos_conf_and_tahoe_mapping() {
        assert_eq!(MACOS_TAHOE_DARWIN_MAJOR, DEFAULT_MIN_MACOS_MAJOR);
        assert_eq!(MACOS_TAHOE_MARKETING_MAJOR, 26);
        assert_eq!(
            TAURI_MIN_MACOS_SYSTEM_VERSION,
            format!("{DEFAULT_MIN_MACOS_MAJOR}.0")
        );

        let conf_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../apps/desktop/src-tauri/tauri.macos.conf.json");
        let raw = std::fs::read_to_string(&conf_path)
            .expect("tauri.macos.conf.json must exist at apps/desktop/src-tauri/tauri.macos.conf.json");
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).expect("tauri.macos.conf.json must be valid JSON");

        let macos_cfg = parsed
            .get("bundle")
            .and_then(|b| b.get("macOS"))
            .expect("bundle.macOS section must exist");
        let min_ver = macos_cfg
            .get("minimumSystemVersion")
            .and_then(|v| v.as_str())
            .expect("bundle.macOS.minimumSystemVersion must be set");
        assert_eq!(
            min_ver, TAURI_MIN_MACOS_SYSTEM_VERSION,
            "tauri.macos.conf.json minimumSystemVersion must align with gate::DEFAULT_MIN_MACOS_MAJOR"
        );
        assert_eq!(
            macos_cfg.get("hardenedRuntime").and_then(|v| v.as_bool()),
            Some(true),
            "hardenedRuntime must remain enabled in tauri.macos.conf.json"
        );
        assert_eq!(
            macos_cfg.get("entitlements").and_then(|v| v.as_str()),
            Some("Entitlements.mac.plist")
        );

        // Verify boundary: Sequoia 15.9 (Darwin 24) and synthetic 24.9 reject; Tahoe 26.0 (Darwin 25) accepts.
        for (major, minor) in [(15, 9), (24, 9)] {
            let hw = info_ver("arm64", true, major, minor, Some("Apple M4"));
            assert!(!evaluate_gate(&hw, DEFAULT_MIN_MACOS_MAJOR, false).is_eligible());
        }
        let tahoe = info_ver("arm64", true, MACOS_TAHOE_MARKETING_MAJOR, 0, Some("Apple M4"));
        assert!(evaluate_gate(&tahoe, DEFAULT_MIN_MACOS_MAJOR, false).is_eligible());
    }

    #[test]
    fn macos_packaging_script_forbids_microphone_usage_and_formal_sha_skip() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

        // 1. Source Info.plist must never declare NSMicrophoneUsageDescription.
        let info_plist = std::fs::read_to_string(
            manifest_dir.join("../../apps/desktop/src-tauri/Info.plist"),
        )
        .expect("apps/desktop/src-tauri/Info.plist must exist");
        assert!(
            !info_plist.contains("NSMicrophoneUsageDescription"),
            "Info.plist must never declare NSMicrophoneUsageDescription"
        );

        // 2. Packaging script must enforce NSMicrophoneUsageDescription ban, LSMinimumSystemVersion >= 25,
        //    and reject skipping engine SHA-256 verification on formal releases.
        let script = std::fs::read_to_string(
            manifest_dir.join("../../scripts/macos/package_and_notarize.sh"),
        )
        .expect("scripts/macos/package_and_notarize.sh must exist");
        assert!(script.contains("NSMicrophoneUsageDescription"));
        assert!(script.contains("LSMinimumSystemVersion"));
        assert!(script.contains("verify_engine_sha256"));
        assert!(script.contains("IS_FORMAL_RELEASE"));
        assert!(script.contains("ALLOW_UNVERIFIED_ENGINE_SHA"));
        assert!(script.contains("Formal release builds MUST NOT skip engine SHA-256 verification"));
    }
}
