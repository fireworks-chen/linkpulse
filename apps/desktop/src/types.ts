export type DeviceOs = "windows" | "macos" | "ios" | "android";

export type DeviceStatus = "online" | "offline" | "connecting" | "in_session";

export type VideoCodec = "hevc" | "av1" | "h264";

export type QualityPreset = "smooth" | "balanced" | "original";

export type CandidateType = "lan_ipv4" | "lan_ipv6" | "p2p_virtual" | "relay";

export type ConnectionState = "disconnected" | "connecting" | "connected" | "reconnecting";

export type QrSessionState = "pending" | "confirmed" | "expired";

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

export interface WinHostStatus {
  supported: boolean;
  apollo_installed: boolean;
  apollo_running: boolean;
  zero_pin_ready: boolean;
  needs_credentials: boolean;
  apollo_username?: string | null;
  summary: string;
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

export const QUALITY_META: Record<
  QualityPreset,
  { index: number; label: string; resolutionTag: string; fps: number }
> = {
  smooth: { index: 0, label: "流畅", resolutionTag: "1080P", fps: 60 },
  balanced: { index: 1, label: "均衡", resolutionTag: "2K", fps: 60 },
  original: { index: 2, label: "原画", resolutionTag: "4K", fps: 120 },
};
