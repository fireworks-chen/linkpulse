use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    LinkPulsePermission, VideoCodec, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT, DEFAULT_LINKPULSE_RTSP_PORT,
};

/// Frozen cross-track host control contract version (`Plan 00 §4`).
pub const HOST_CONTRACT_VERSION: u32 = 1;

/// Prefix printed to `stdout` by both headless Windows and macOS streaming engines once
/// their ephemeral loopback management API is bound and ready.
pub const ENGINE_READY_PREFIX: &str = "LINKPULSE_CORE_READY ";

fn default_contract_version() -> u32 {
    HOST_CONTRACT_VERSION
}

fn default_http_port() -> u16 {
    DEFAULT_LINKPULSE_HTTP_PORT
}

fn default_https_port() -> u16 {
    DEFAULT_LINKPULSE_HTTPS_PORT
}

fn default_lan_ctrl_port() -> u16 {
    DEFAULT_LINKPULSE_LAN_CTRL_PORT
}

fn default_rtsp_port() -> u16 {
    DEFAULT_LINKPULSE_RTSP_PORT
}

/// Level of remote-host capability currently supported by this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSupportLevel {
    /// Full remote host: video, audio, and input injection are available.
    FullHost,
    /// Video streaming works, but remote input is gated (e.g., macOS missing Accessibility).
    ViewOnlyHost,
    /// Machine gracefully runs in controller-only mode (e.g., Intel Mac / macOS < 25 / mobile).
    #[default]
    ControllerOnlyFallback,
    /// Platform has no host integration.
    Unsupported,
}

/// Virtual display driver / reflection capability on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualDisplayCapability {
    #[default]
    Unsupported,
    /// Windows SudoVDA driver is not yet registered/ready.
    DriverMissing,
    /// Windows SudoVDA (or equivalent) is installed and ready.
    Ready,
    /// macOS experimental opt-in virtual display (`CGVirtualDisplay` soft reflection).
    ExperimentalOptIn,
}

/// Host system audio capture pipeline mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioCaptureMode {
    /// Windows WASAPI loopback capture.
    WasapiLoopback,
    /// macOS Core Audio Process Tap (driverless, supports local mute).
    CoreAudioProcessTap,
    /// Audio capture unavailable or permission denied; video streams silently (A4 fallback).
    UnavailableMuted,
    #[default]
    Disabled,
}

/// Machine-readable degradation / remediation codes surfaced by Windows and macOS hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostDegradationCode {
    /// Hardware or OS version is below host baseline (e.g., Intel Mac or macOS < 25).
    UnsupportedHardwareOrOs,
    /// macOS Screen Recording permission is missing.
    PermissionScreenRecording,
    /// macOS Accessibility (post-event) permission is missing; degraded to view-only.
    PermissionAccessibility,
    /// macOS ScreenCaptureKit monthly re-confirmation interrupted capture (`-3801/-3817`).
    SckMonthlyRecheckRequired,
    /// System audio capture failed; video stream remains active muted.
    AudioCaptureDegraded,
    /// Remote session cannot capture while the host screen is locked (macOS).
    ScreenLocked,
    /// No active physical or virtual display available (e.g., clamshell closed without display).
    NoActiveDisplay,
    /// Windows `LinkPulseService` is not installed.
    ServiceNotInstalled,
    /// Windows `LinkPulseService` Named Pipe is unreachable.
    ServiceUnavailable,
    /// Bundled headless streaming engine binary is missing.
    EngineMissing,
    /// Headless streaming engine is currently stopped.
    EngineNotRunning,
    /// Windows SudoVDA virtual display driver is missing or disabled.
    VirtualDisplayDriverMissing,
    /// Local firewall rules may block streaming ports.
    FirewallBlocked,
    /// Requested AV1 / 4:4:4 fell back to hardware HEVC 4:2:0.
    CodecFallbackHevc,
    /// Installed external media engine lacks secure non-env token handoff and must be upgraded.
    EngineUpgradeRequired,
    /// Engine revocation failed; host isolated/quarantined the media engine fail-closed.
    EngineIsolatedAfterRevokeFailure,
}

/// Advertised ordinary-user host tool capabilities negotiated over the `:48191` bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ToolCapabilities {
    #[serde(default)]
    pub bus_tls_h2: bool,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub port_mapping: bool,
    #[serde(default)]
    pub clipboard_text: bool,
    #[serde(default)]
    pub clipboard_files: bool,
    #[serde(default)]
    pub file_transfer: bool,
    #[serde(default)]
    pub drag_drop: bool,
    #[serde(default)]
    pub host_send_float: bool,
}

/// OS privacy permission category for `HostControlContract::open_permission_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    ScreenRecording,
    Accessibility,
    SystemAudio,
    LocalNetwork,
}

/// macOS-only live TCC privacy permission status snapshot.
///
/// Always returns `is_macos = false` on Windows/Linux so the macOS permission banner and
/// configuration dialog are strictly scoped to macOS hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacPermissionStatus {
    #[serde(default)]
    pub is_macos: bool,
    #[serde(default)]
    pub host_eligible: bool,
    #[serde(default)]
    pub os_major: u32,
    #[serde(default)]
    pub os_minor: u32,
    #[serde(default)]
    pub os_patch: u32,
    #[serde(default)]
    pub accessibility_granted: bool,
    #[serde(default)]
    pub screen_recording_granted: bool,
    /// True when Screen Recording was missing and has been requested/opened during this
    /// process lifetime (macOS TCC commonly requires restarting the app before a newly
    /// granted Screen Recording switch becomes active in the running process).
    #[serde(default)]
    pub screen_recording_may_need_restart: bool,
    #[serde(default)]
    pub running_in_app_bundle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
}

impl MacPermissionStatus {
    /// Clean non-macOS snapshot (`is_macos = false`).
    pub fn non_macos() -> Self {
        Self::default()
    }

    /// Returns `true` when both Accessibility and Screen Recording are granted.
    pub const fn all_required_granted(&self) -> bool {
        self.accessibility_granted && self.screen_recording_granted
    }
}

/// Advertised streaming capabilities and port bindings of a LinkPulse host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    #[serde(default = "default_contract_version")]
    pub contract_version: u32,
    #[serde(default)]
    pub support_level: HostSupportLevel,
    #[serde(default)]
    pub virtual_display: VirtualDisplayCapability,
    #[serde(default)]
    pub audio_capture: AudioCaptureMode,
    #[serde(default)]
    pub codecs: Vec<VideoCodec>,
    #[serde(default)]
    pub supports_hevc_10bit: bool,
    #[serde(default)]
    pub supports_av1: bool,
    #[serde(default)]
    pub supports_yuv444: bool,
    #[serde(default)]
    pub supports_sas: bool,
    #[serde(default)]
    pub supports_per_client_virtual_display: bool,
    #[serde(default)]
    pub max_width: u32,
    #[serde(default)]
    pub max_height: u32,
    #[serde(default)]
    pub max_fps: u32,
    #[serde(default = "default_http_port")]
    pub stream_http_port: u16,
    #[serde(default = "default_https_port")]
    pub stream_https_port: u16,
    #[serde(default = "default_lan_ctrl_port")]
    pub lan_ctrl_port: u16,
    #[serde(default = "default_rtsp_port")]
    pub rtsp_port: u16,
    #[serde(default)]
    pub gpu_adapter: Option<String>,
    /// Optional SHA-256 SPKI pin (`spki-<64hex>`) of the host's Apollo/Sunshine `:48184` HTTPS
    /// media engine when it uses a separate certificate from the `:48191` business bus (C17).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_spki_sha256: Option<String>,
    #[serde(default)]
    pub tools: ToolCapabilities,
}

impl Default for HostCapabilities {
    fn default() -> Self {
        Self {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::ControllerOnlyFallback,
            virtual_display: VirtualDisplayCapability::Unsupported,
            audio_capture: AudioCaptureMode::Disabled,
            codecs: vec![VideoCodec::H264],
            supports_hevc_10bit: false,
            supports_av1: false,
            supports_yuv444: false,
            supports_sas: false,
            supports_per_client_virtual_display: false,
            max_width: 1920,
            max_height: 1080,
            max_fps: 60,
            stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
            stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            rtsp_port: DEFAULT_LINKPULSE_RTSP_PORT,
            gpu_adapter: None,
            media_spki_sha256: None,
            tools: ToolCapabilities::default(),
        }
    }
}

/// Real-time status snapshot returned by `HostControlContract::status` and `probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRuntimeStatus {
    #[serde(default = "default_contract_version")]
    pub contract_version: u32,
    #[serde(default)]
    pub support_level: HostSupportLevel,
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default)]
    pub low_power_mode_enabled: bool,
    #[serde(default)]
    pub engine_installed: bool,
    #[serde(default)]
    pub engine_running: bool,
    #[serde(default)]
    pub view_only_enforced: bool,
    #[serde(default)]
    pub active_sessions: u32,
    #[serde(default)]
    pub host_spki_sha256: Option<String>,
    #[serde(default)]
    pub degradation: Option<HostDegradationCode>,
    #[serde(default)]
    pub missing_permissions: Vec<PermissionKind>,
    #[serde(default)]
    pub capabilities: HostCapabilities,
    #[serde(default)]
    pub summary: String,
    pub updated_at: DateTime<Utc>,
}

impl Default for HostRuntimeStatus {
    fn default() -> Self {
        Self::unsupported("当前平台仅运行在主控模式")
    }
}

impl HostRuntimeStatus {
    /// Builds a clean controller-only fallback status snapshot.
    pub fn unsupported(summary: impl Into<String>) -> Self {
        Self {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::ControllerOnlyFallback,
            allow_remote: false,
            low_power_mode_enabled: false,
            engine_installed: false,
            engine_running: false,
            view_only_enforced: false,
            active_sessions: 0,
            host_spki_sha256: None,
            degradation: Some(HostDegradationCode::UnsupportedHardwareOrOs),
            missing_permissions: Vec::new(),
            capabilities: HostCapabilities::default(),
            summary: summary.into(),
            updated_at: Utc::now(),
        }
    }
}

/// One-time 180-second pairing ticket issued by the loopback streaming engine (`host.issue_otp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineOtpTicket {
    pub pin: String,
    pub passphrase: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub host_spki_sha256: Option<String>,
}

/// Paired client entry reported by the headless streaming engine (`host.clients.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedEngineClient {
    pub uuid: String,
    pub name: String,
    pub permission: LinkPulsePermission,
    #[serde(default)]
    pub always_use_virtual_display: bool,
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub paired_at: Option<DateTime<Utc>>,
}

/// JSON payload emitted after [`ENGINE_READY_PREFIX`] on engine `stdout` (Plan 00 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineReadyHandshake {
    pub port: u16,
    pub pid: u32,
    pub http_port: u16,
    pub https_port: u16,
    pub spki_sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_capabilities_defaults_use_linkpulse_ports() {
        let caps = HostCapabilities::default();
        assert_eq!(caps.contract_version, HOST_CONTRACT_VERSION);
        assert_eq!(caps.stream_http_port, 48189);
        assert_eq!(caps.stream_https_port, 48184);
        assert_eq!(caps.lan_ctrl_port, 48191);
        assert_eq!(caps.rtsp_port, 48210);
    }

    #[test]
    fn engine_ready_handshake_deserializes_spec_line() {
        let line = r#"LINKPULSE_CORE_READY {"port":54321,"pid":12345,"http_port":48189,"https_port":48184,"spki_sha256":"spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
        let payload = line
            .strip_prefix(ENGINE_READY_PREFIX)
            .expect("prefix matches");
        let parsed: EngineReadyHandshake =
            serde_json::from_str(payload).expect("deserialize ready handshake");
        assert_eq!(parsed.port, 54321);
        assert_eq!(parsed.pid, 12345);
        assert_eq!(parsed.http_port, DEFAULT_LINKPULSE_HTTP_PORT);
        assert_eq!(parsed.https_port, DEFAULT_LINKPULSE_HTTPS_PORT);
        assert!(parsed.spki_sha256.starts_with("spki-"));
    }

    #[test]
    fn host_runtime_status_serde_roundtrip() {
        let status = HostRuntimeStatus::unsupported("Intel Mac 仅支持主控模式");
        let json = serde_json::to_string(&status).expect("serialize status");
        let decoded: HostRuntimeStatus = serde_json::from_str(&json).expect("deserialize status");
        assert_eq!(decoded.contract_version, HOST_CONTRACT_VERSION);
        assert_eq!(
            decoded.support_level,
            HostSupportLevel::ControllerOnlyFallback
        );
        assert!(!decoded.low_power_mode_enabled);
        assert_eq!(
            decoded.degradation,
            Some(HostDegradationCode::UnsupportedHardwareOrOs)
        );
    }

    #[test]
    fn host_runtime_status_low_power_mode_wire_compat() {
        // Older payloads without `low_power_mode_enabled` must default to false.
        let mut val = serde_json::to_value(HostRuntimeStatus::unsupported("test"))
            .expect("serialize status to value");
        val.as_object_mut()
            .expect("json object")
            .remove("low_power_mode_enabled");
        let decoded: HostRuntimeStatus =
            serde_json::from_value(val).expect("deserialize legacy status without low_power_mode");
        assert!(!decoded.low_power_mode_enabled);

        let mut lpm_status = HostRuntimeStatus::unsupported("lpm");
        lpm_status.low_power_mode_enabled = true;
        let roundtrip: HostRuntimeStatus = serde_json::from_str(
            &serde_json::to_string(&lpm_status).expect("serialize lpm status"),
        )
        .expect("deserialize lpm status");
        assert!(roundtrip.low_power_mode_enabled);
    }
}
