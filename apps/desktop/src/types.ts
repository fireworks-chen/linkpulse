export type DeviceOs = "windows" | "macos" | "ios" | "android";

export type DeviceStatus = "online" | "offline" | "connecting" | "in_session";

export type VideoCodec = "hevc" | "av1" | "h264";

export type QualityPreset = "smooth" | "balanced" | "original";

export type CandidateType = "lan_ipv4" | "lan_ipv6" | "p2p_virtual" | "relay";

export type ConnectionState = "disconnected" | "connecting" | "connected" | "reconnecting";

export type QrSessionState = "pending" | "confirmed" | "expired";

export type HostSupportLevel =
  | "full_host"
  | "view_only_host"
  | "controller_only_fallback"
  | "unsupported";

export type VirtualDisplayCapability =
  | "unsupported"
  | "driver_missing"
  | "ready"
  | "experimental_opt_in";

export type AudioCaptureMode =
  | "wasapi_loopback"
  | "core_audio_process_tap"
  | "unavailable_muted"
  | "disabled";

export type HostDegradationCode =
  | "unsupported_hardware_or_os"
  | "permission_screen_recording"
  | "permission_accessibility"
  | "sck_monthly_recheck_required"
  | "audio_capture_degraded"
  | "screen_locked"
  | "no_active_display"
  | "service_not_installed"
  | "service_unavailable"
  | "engine_missing"
  | "engine_not_running"
  | "virtual_display_driver_missing"
  | "firewall_blocked"
  | "codec_fallback_hevc";

export type PermissionKind =
  | "screen_recording"
  | "accessibility"
  | "system_audio"
  | "local_network";

export type PermissionPreset = "full_control" | "view_only" | "custom";

export type RemoteAuthPolicy =
  | "lan_local_trust"
  | "same_account_preferred"
  | "same_account_required";

export type TrustOrigin = "lan_interactive" | "lan_otp_qr" | "same_account";

export interface LinkPulsePermission {
  view: boolean;
  list_apps: boolean;
  launch: boolean;
  input_mouse: boolean;
  input_keyboard: boolean;
  input_touch: boolean;
  input_pen: boolean;
  input_controller: boolean;
  clipboard_read: boolean;
  clipboard_write: boolean;
  file_transfer: boolean;
  server_cmd: boolean;
}

export const FULL_CONTROL_PERMISSION: LinkPulsePermission = {
  view: true,
  list_apps: true,
  launch: true,
  input_mouse: true,
  input_keyboard: true,
  input_touch: true,
  input_pen: true,
  input_controller: true,
  clipboard_read: true,
  clipboard_write: true,
  file_transfer: true,
  server_cmd: true,
};

export const VIEW_ONLY_PERMISSION: LinkPulsePermission = {
  view: true,
  list_apps: true,
  launch: true,
  input_mouse: false,
  input_keyboard: false,
  input_touch: false,
  input_pen: false,
  input_controller: false,
  clipboard_read: false,
  clipboard_write: false,
  file_transfer: false,
  server_cmd: false,
};

export function classifyPermissionPreset(perm: LinkPulsePermission): PermissionPreset {
  const hasAllInput =
    perm.input_mouse &&
    perm.input_keyboard &&
    perm.input_touch &&
    perm.input_pen &&
    perm.input_controller;
  const hasAnyInput =
    perm.input_mouse ||
    perm.input_keyboard ||
    perm.input_touch ||
    perm.input_pen ||
    perm.input_controller;

  if (
    perm.view &&
    perm.list_apps &&
    perm.launch &&
    hasAllInput &&
    perm.clipboard_read &&
    perm.clipboard_write &&
    perm.file_transfer &&
    perm.server_cmd
  ) {
    return "full_control";
  }

  if (
    perm.view &&
    !hasAnyInput &&
    !perm.clipboard_read &&
    !perm.clipboard_write &&
    !perm.file_transfer &&
    !perm.server_cmd
  ) {
    return "view_only";
  }

  return "custom";
}

export interface HostCapabilities {
  contract_version: number;
  support_level: HostSupportLevel;
  virtual_display: VirtualDisplayCapability;
  audio_capture: AudioCaptureMode;
  codecs: VideoCodec[];
  supports_hevc_10bit: boolean;
  supports_av1: boolean;
  supports_yuv444: boolean;
  supports_sas: boolean;
  supports_per_client_virtual_display: boolean;
  max_width: number;
  max_height: number;
  max_fps: number;
  stream_http_port: number;
  stream_https_port: number;
  lan_ctrl_port: number;
  rtsp_port: number;
  gpu_adapter?: string | null;
}

export interface HostRuntimeStatus {
  contract_version: number;
  support_level: HostSupportLevel;
  allow_remote: boolean;
  engine_installed: boolean;
  engine_running: boolean;
  view_only_enforced: boolean;
  active_sessions: number;
  host_spki_sha256?: string | null;
  degradation?: HostDegradationCode | null;
  missing_permissions: PermissionKind[];
  capabilities: HostCapabilities;
  summary: string;
  updated_at: string;
}

export interface PairedEngineClient {
  uuid: string;
  name: string;
  permission: LinkPulsePermission;
  always_use_virtual_display: boolean;
  connected: boolean;
  spki_sha256?: string | null;
  paired_at?: string | null;
}

export interface TrustedHostRecord {
  device_id: string;
  name: string;
  os: DeviceOs;
  spki_sha256: string;
  origin: TrustOrigin;
  last_known_addr?: string | null;
  stream_http_port?: number | null;
  stream_https_port?: number | null;
  lan_ctrl_port?: number | null;
  mac_address?: string | null;
  account_id?: string | null;
  trusted_at: string;
  last_connected_at?: string | null;
}

export interface LanTrustCodeTicket {
  code: string;
  qr_uri: string;
  host_device_id: string;
  host_spki_sha256: string;
  permission: LinkPulsePermission;
  expires_at: string;
}

export interface LanPairIncomingEvent {
  request_id: string;
  client_device_id: string;
  client_name: string;
  client_os: DeviceOs;
  client_spki_sha256: string;
  sas_code: string;
  requested_permission: PermissionPreset;
  expires_at: string;
}

export type LanPairDecision =
  | { action: "approve_full_control" }
  | { action: "approve_view_only" }
  | { action: "approve_custom"; permission: LinkPulsePermission }
  | { action: "reject" };

export interface ConnectionCandidate {
  type: CandidateType;
  addr: string;
  priority: number;
}

export interface DeviceCapabilities {
  os: DeviceOs;
  max_resolution: string;
  max_fps: number;
  codecs: VideoCodec[];
  chroma_444: boolean;
  virtual_display: boolean;
}

export interface DeviceInfo {
  device_id: string;
  name: string;
  os: DeviceOs;
  os_version: string;
  status: DeviceStatus;
  latency_ms: number | null;
  connection_label: string;
  display_label: string;
  codec_label: string;
  capabilities: DeviceCapabilities;
  candidates: ConnectionCandidate[];
  mac_address?: string | null;
  allow_remote?: boolean;
  last_seen?: string | null;
  probe_port?: number | null;
  is_self?: boolean;
  is_trusted?: boolean;
  trust_origin?: TrustOrigin | null;
  spki_sha256?: string | null;
}

export interface LocalHostState {
  allow_remote: boolean;
  local_ip: string;
  host_port: number;
  active_sessions: number;
  probe_port?: number;
  device_id?: string;
  device_name?: string;
  mac_address?: string | null;
}

export interface UserProfile {
  user_id: string;
  account: string;
  display_name: string;
}

export interface AuthResponse {
  access_token: string;
  expires_at: string;
  user: UserProfile;
}

export interface AuthSessionState {
  authenticated: boolean;
  server_url: string;
  user: UserProfile | null;
  connection_state: ConnectionState;
}

export interface QrSessionCreateResponse {
  qr_id: string;
  qr_payload: string;
  expires_at: string;
}

export interface QrSessionStatusResponse {
  qr_id: string;
  status: QrSessionState;
  expires_at: string;
  auth?: AuthResponse | null;
}

export interface WakeDeviceResponse {
  target_device_id: string;
  mac_address?: string | null;
  relayed_agents: number;
  message: string;
}

export interface SessionRequest {
  target_device_id: string;
  quality: QualityPreset;
  view_only: boolean;
  virtual_display: boolean;
  client_width: number;
  client_height: number;
  client_fps: number;
  client_cert_pem?: string | null;
}

export interface NativeSessionDescriptor {
  session_id: string;
  target_device_id: string;
  quality: QualityPreset;
  backend: "macos_metal_video_toolbox" | "windows_d3d11_hardware" | "headless_prototype";
  view_only: boolean;
  virtual_display: boolean;
}

export type AppScreen = "devices" | "login" | "session";

export type NoticeTone = "info" | "warning" | "error";

export interface DiagnosticNotice {
  id: number;
  tone: NoticeTone;
  title: string;
  message: string;
  timestamp: string;
}

export const QUALITY_META: Record<
  QualityPreset,
  { index: number; label: string; resolutionTag: string; fps: number }
> = {
  smooth: { index: 0, label: "流畅", resolutionTag: "1080P", fps: 60 },
  balanced: { index: 1, label: "均衡", resolutionTag: "2K", fps: 60 },
  original: { index: 2, label: "原画", resolutionTag: "4K", fps: 120 },
};
