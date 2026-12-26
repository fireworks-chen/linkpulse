import { invoke } from "@tauri-apps/api/core";
import type {
  DeviceInfo,
  LocalHostState,
  NativeSessionDescriptor,
  QualityPreset,
  SessionRequest,
} from "../types";

export const DEMO_DEVICES: DeviceInfo[] = [
  {
    device_id: "workstation",
    name: "主力工作站",
    os: "windows",
    os_version: "Windows 11",
    status: "online",
    latency_ms: 4,
    connection_label: "4ms · 局域网直连",
    display_label: "4K 120Hz",
    codec_label: "HEVC 硬件",
    capabilities: {
      os: "windows",
      max_resolution: "3840x2160",
      max_fps: 120,
      codecs: ["hevc", "av1", "h264"],
      chroma_444: true,
      virtual_display: true,
    },
    candidates: [
      { type: "lan_ipv4", addr: "192.168.1.88:47989", priority: 100 },
      { type: "lan_ipv6", addr: "[fe80::1]:47989", priority: 90 },
    ],
  },
  {
    device_id: "macbook",
    name: "MacBook Pro",
    os: "macos",
    os_version: "macOS Sequoia",
    status: "online",
    latency_ms: 6,
    connection_label: "6ms · 局域网直连",
    display_label: "3024×1964 120Hz",
    codec_label: "HEVC 硬件",
    capabilities: {
      os: "macos",
      max_resolution: "3024x1964",
      max_fps: 120,
      codecs: ["hevc", "h264"],
      chroma_444: false,
      virtual_display: false,
    },
    candidates: [{ type: "lan_ipv4", addr: "192.168.1.104:47989", priority: 100 }],
  },
  {
    device_id: "homepc",
    name: "家用主机",
    os: "windows",
    os_version: "Windows 11",
    status: "offline",
    latency_ms: null,
    connection_label: "离线",
    display_label: "2560×1440 144Hz",
    codec_label: "HEVC 硬件",
    capabilities: {
      os: "windows",
      max_resolution: "2560x1440",
      max_fps: 144,
      codecs: ["hevc", "h264"],
      chroma_444: true,
      virtual_display: true,
    },
    candidates: [{ type: "lan_ipv4", addr: "192.168.1.120:47989", priority: 100 }],
  },
];

export const DEFAULT_LOCAL_HOST: LocalHostState = {
  allow_remote: true,
  local_ip: "192.168.1.104",
  host_port: 47989,
  active_sessions: 0,
};

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function fetchDevices(): Promise<DeviceInfo[]> {
  if (!isTauriRuntime()) return DEMO_DEVICES;
  try {
    return await invoke<DeviceInfo[]>("get_devices");
  } catch {
    return DEMO_DEVICES;
  }
}

export async function fetchLocalHostState(): Promise<LocalHostState> {
  if (!isTauriRuntime()) return DEFAULT_LOCAL_HOST;
  try {
    return await invoke<LocalHostState>("get_local_host_state");
  } catch {
    return DEFAULT_LOCAL_HOST;
  }
}

export async function updateAllowRemote(allow: boolean): Promise<LocalHostState> {
  if (!isTauriRuntime()) {
    return { ...DEFAULT_LOCAL_HOST, allow_remote: allow };
  }
  return invoke<LocalHostState>("set_allow_remote", { allow });
}

export async function updateQualityPreset(quality: QualityPreset): Promise<QualityPreset> {
  if (!isTauriRuntime()) return quality;
  return invoke<QualityPreset>("set_quality_preset", { quality });
}

export async function startRemoteSession(
  request: SessionRequest
): Promise<NativeSessionDescriptor> {
  if (!isTauriRuntime()) {
    return {
      session_id: "phase0-preview",
      target_device_id: request.target_device_id,
      quality: request.quality,
      backend: "headless_prototype",
      view_only: request.view_only,
      virtual_display: request.virtual_display,
    };
  }
  return invoke<NativeSessionDescriptor>("start_remote_session", { request });
}

export async function stopRemoteSession(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("stop_remote_session");
}

export async function sendWakeOnLan(deviceId: string): Promise<string> {
  if (!isTauriRuntime()) {
    return `已向 ${deviceId} 发送局域网唤醒包（Phase 0 演示）`;
  }
  return invoke<string>("wake_device", { deviceId });
}
