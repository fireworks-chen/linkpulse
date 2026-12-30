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
  | "codec_fallback_hevc"
  | "engine_upgrade_required"
  | "engine_isolated_after_revoke_failure";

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

/** Advertised ordinary-user host tool capabilities negotiated over the `:48191` bus. */
export interface ToolCapabilities {
  bus_tls_h2: boolean;
  terminal: boolean;
  port_mapping: boolean;
  clipboard_text: boolean;
  clipboard_files: boolean;
  file_transfer: boolean;
  drag_drop: boolean;
  host_send_float: boolean;
}

export const DEFAULT_TOOL_CAPABILITIES: ToolCapabilities = {
  bus_tls_h2: false,
  terminal: false,
  port_mapping: false,
  clipboard_text: false,
  clipboard_files: false,
  file_transfer: false,
  drag_drop: false,
  host_send_float: false,
};

/** Independent host-side tool permissions (least-privilege default: all false). */
export interface ToolPermission {
  clipboard_read: boolean;
  clipboard_write: boolean;
  file_upload: boolean;
  file_download: boolean;
  terminal: boolean;
  port_mapping: boolean;
}

export const TOOL_PERMISSION_NONE: ToolPermission = {
  clipboard_read: false,
  clipboard_write: false,
  file_upload: false,
  file_download: false,
  terminal: false,
  port_mapping: false,
};

export const TOOL_PERMISSION_ALL: ToolPermission = {
  clipboard_read: true,
  clipboard_write: true,
  file_upload: true,
  file_download: true,
  terminal: true,
  port_mapping: true,
};

/** Unified Layer-4 LinkPulse session permission model separating media from host tools. */
export interface SessionPermission {
  view: boolean;
  input: boolean;
  tools: ToolPermission;
}

export const SESSION_PERMISSION_DENY_ALL: SessionPermission = {
  view: false,
  input: false,
  tools: { ...TOOL_PERMISSION_NONE },
};

export const SESSION_PERMISSION_VIEW_ONLY: SessionPermission = {
  view: true,
  input: false,
  tools: { ...TOOL_PERMISSION_NONE },
};

export const SESSION_PERMISSION_CONTROL_ONLY: SessionPermission = {
  view: true,
  input: true,
  tools: { ...TOOL_PERMISSION_NONE },
};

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
  tools?: ToolCapabilities;
}

export interface HostRuntimeStatus {
  contract_version: number;
  support_level: HostSupportLevel;
  allow_remote: boolean;
  low_power_mode_enabled?: boolean;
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

/** macOS-only live TCC privacy permission status snapshot (always `is_macos: false` on non-macOS). */
export interface MacPermissionStatus {
  is_macos: boolean;
  host_eligible: boolean;
  os_major: number;
  os_minor: number;
  os_patch: number;
  accessibility_granted: boolean;
  screen_recording_granted: boolean;
  screen_recording_may_need_restart: boolean;
  running_in_app_bundle: boolean;
  bundle_id?: string | null;
  executable_path?: string | null;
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

export interface HostControlledPeer {
  uuid: string;
  name: string;
  view_only: boolean;
  os?: DeviceOs | null;
}

export interface HostControlledSnapshot {
  active_sessions: number;
  controllers: HostControlledPeer[];
  started_at_ms?: number | null;
}

export interface TrustedHostRecord {
  device_id: string;
  name: string;
  os: DeviceOs;
  spki_sha256: string;
  media_spki_sha256?: string | null;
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
  lan_ctrl_port?: number | null;
  host_capabilities?: HostCapabilities | null;
  is_self?: boolean;
  apollo_http_port?: number | null;
  apollo_https_port?: number | null;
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

export interface QrSessionConfirmResponse {
  qr_id: string;
  status: QrSessionState;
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
  client_unique_id?: string | null;
  client_name?: string | null;
  controller_spki_sha256?: string | null;
  requested_permissions?: SessionPermission | null;
}

export interface SessionGrant {
  session_id: string;
  target_device_id: string;
  token: string;
  expires_at: string;
  candidates: ConnectionCandidate[];
  controller_spki_sha256?: string | null;
  allowed_permissions: SessionPermission;
  revoked?: boolean;
}

export interface ConsumeSessionRequest {
  token: string;
  controller_spki_sha256?: string | null;
}

export interface ConsumeSessionResponse {
  valid: boolean;
  session_id: string;
  target_device_id: string;
  controller_spki_sha256?: string | null;
  allowed_permissions: SessionPermission;
}

/** Correlation metadata attached to desktop streaming/session lifecycle events. */
export interface SessionEventMeta {
  attempt_id?: string | null;
  session_id?: string | null;
  seq: number;
}

export type SessionStatusPhase =
  | "connecting"
  | "pairing"
  | "launching"
  | "streaming"
  | "first_frame_presented"
  | "view_only"
  | "virtual_display_on"
  | "virtual_display_off"
  | "network_poor"
  | "network_okay"
  | "recovering"
  | "decode_stall"
  | "engine_restarting"
  | "connection_timeout"
  | "notice"
  | (string & {});

export interface SessionStatusEvent {
  session_id: string;
  target_device_id: string;
  phase: SessionStatusPhase;
  message: string;
  attempt_id?: string | null;
  seq?: number;
  meta?: SessionEventMeta | null;
}

export interface SessionEndedEvent {
  session_id: string;
  target_device_id: string;
  reason: string;
  attempt_id?: string | null;
  seq?: number;
  meta?: SessionEventMeta | null;
}

export interface WolExecutedEvent {
  target_device_id: string;
  mac_address: string;
}

export interface NativeSessionDescriptor {
  session_id: string;
  target_device_id: string;
  quality: QualityPreset;
  backend: "macos_metal_video_toolbox" | "windows_d3d11_hardware" | "headless_prototype";
  view_only: boolean;
  virtual_display: boolean;
}

export interface StreamTelemetry {
  rtt_ms: number;
  fps: number;
  width: number;
  height: number;
  bitrate_kbps: number;
  codec: VideoCodec;
  virtual_display: boolean;
  audio_enabled: boolean;
  view_only: boolean;
}

// ---------------------------------------------------------------------------
// Frozen v3 `:48191` Host Business Bus & Feature DTOs (`linkpulse-proto` v3)
// ---------------------------------------------------------------------------

export type BusStreamKind =
  | "control"
  | "events"
  | "terminal"
  | "forward"
  | "transfer"
  | "clipboard";

export interface PortForwardRule {
  id: string;
  name: string;
  local_bind: string;
  local_port: number;
  remote_host: string;
  remote_port: number;
  enabled: boolean;
  active_connections: number;
  bytes_tx: number;
  bytes_rx: number;
}

export interface ClipboardFileDescriptor {
  id: string;
  name: string;
  size_bytes: number;
  is_dir: boolean;
  sha256?: string | null;
}

export interface ClipboardStateSnapshot {
  enabled: boolean;
  last_seq: number;
  last_text_sha256?: string | null;
  pending_files: ClipboardFileDescriptor[];
}

export type TransferDirection = "upload" | "download";

export type TransferState =
  | "pending"
  | "active"
  | "paused"
  | "completed"
  | "cancelled"
  | "failed";

export type ConflictPolicy = "rename" | "overwrite" | "skip";

export type TransferSourceKind =
  | "file_manager"
  | "window_drop"
  | "host_send_float"
  | "clipboard_file";

export interface RemoteDirEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size_bytes: number;
  modified_at?: string | null;
}

export interface TransferItem {
  transfer_id: string;
  direction: TransferDirection;
  source_kind: TransferSourceKind;
  file_name: string;
  local_path: string;
  remote_path: string;
  total_bytes: number;
  transferred_bytes: number;
  sha256?: string | null;
  state: TransferState;
  conflict_policy: ConflictPolicy;
  error?: string | null;
}

export interface TransferRequest {
  transfer_id: string;
  direction: TransferDirection;
  source_kind: TransferSourceKind;
  local_path: string;
  remote_dir: string;
  remote_name?: string | null;
  conflict_policy: ConflictPolicy;
}

export type AssistCodeMode = "temporary" | "manual_only";

export type AssistSessionState = "pending" | "active" | "expired" | "revoked";

export interface AssistDeviceIdentity {
  device_id: string;
  nine_digit_code: string;
  spki_sha256?: string | null;
  allow_assist: boolean;
  code_mode: AssistCodeMode;
}

export interface AssistCodeTicket {
  assist_id: string;
  device_id: string;
  nine_digit_code: string;
  temp_code: string;
  expires_at: string;
  allowed_permissions: SessionPermission;
  max_duration_secs: number;
}

export interface AssistRedeemRequest {
  nine_digit_code: string;
  temp_code: string;
  controller_device_id: string;
  controller_spki_sha256: string;
  controller_name: string;
}

export interface AssistRedeemResponse {
  assist_id: string;
  target_device_id: string;
  target_spki_sha256?: string | null;
  grant: SessionGrant;
}

export interface PartnerFavorite {
  device_id: string;
  nine_digit_code?: string | null;
  name: string;
  remark?: string | null;
  os: DeviceOs;
  spki_sha256?: string | null;
  added_at: string;
}

export interface DeviceRemarkRequest {
  remark: string;
}

export interface DeviceRemarkRecord {
  device_id: string;
  remark: string;
  updated_at: string;
}

export type MediaRouteUnreachableReason =
  | "no_direct_or_virtual_mesh_path"
  | "relay_business_only";

export interface RelayTicket {
  ticket_id: string;
  relay_url: string;
  session_id: string;
  target_device_id: string;
  controller_spki_sha256: string;
  token: string;
  expires_at: string;
  supports_business_bus: boolean;
  supports_media_direct: boolean;
}

export interface TerminalOpenRequest {
  target_device_id: string;
  cols: number;
  rows: number;
  shell?: string | null;
  cwd?: string | null;
}

export interface TerminalSessionInfo {
  terminal_id: string;
  target_device_id: string;
  shell: string;
  pid?: number | null;
  cols: number;
  rows: number;
}

export type CloseWindowAction = "hide_to_tray" | "exit";

export type ProxyProtocol = "none" | "http" | "socks5";

export interface DesktopShortcutBinding {
  id: string;
  label: string;
  keys: string[];
}

export interface DesktopPreferences {
  theme: "light" | "dark";
  close_to_tray: boolean;
  close_action: CloseWindowAction;
  auto_start: boolean;
  prevent_sleep_when_hosted: boolean;
  allow_wol: boolean;
  auto_update: boolean;
  drag_file_send_float: boolean;
  detect_clipboard_device_id: boolean;
  receive_dir: string;
  allow_assist: boolean;
  allow_same_account: boolean;
  allow_assist_file_transfer: boolean;
  assist_code_mode: AssistCodeMode;
  proxy_protocol: ProxyProtocol;
  proxy_host: string;
  proxy_port: number | null;
  shortcuts: DesktopShortcutBinding[];
  local_only_keys: DesktopShortcutBinding[];
  win_key_map: "Command" | "Control" | "Option";
  alt_key_map: "Option" | "Command" | "Control";
  /** Persisted host-side TrustStore tool consent map hydrated from `desktop_prefs_get` (C03). */
  controller_tool_permissions?: Record<string, ToolPermission>;
}

export interface ClientLockStatus {
  enabled: boolean;
  locked: boolean;
  corrupted?: boolean;
  algorithm: "argon2id" | "none";
  updated_at?: string | null;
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
