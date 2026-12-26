export type DeviceOs = "windows" | "macos" | "ios" | "android";

export type DeviceStatus = "online" | "offline" | "connecting" | "in_session";

export type VideoCodec = "hevc" | "av1" | "h264";

export type QualityPreset = "smooth" | "balanced" | "original";

export type CandidateType = "lan_ipv4" | "lan_ipv6" | "p2p_virtual" | "relay";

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
}

export interface LocalHostState {
  allow_remote: boolean;
  local_ip: string;
  host_port: number;
  active_sessions: number;
}

export interface SessionRequest {
  target_device_id: string;
  quality: QualityPreset;
  view_only: boolean;
  virtual_display: boolean;
  client_width: number;
  client_height: number;
  client_fps: number;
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
