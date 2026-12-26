import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AuthResponse,
  AuthSessionState,
  ConnectionState,
  DeviceInfo,
  LocalHostState,
  NativeSessionDescriptor,
  QrSessionCreateResponse,
  QrSessionStatusResponse,
  QualityPreset,
  SessionRequest,
  WakeDeviceResponse,
  WinHostStatus,
} from "../types";

export const DEFAULT_SERVER_URL = "http://127.0.0.1:8787";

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
    mac_address: "AA:BB:CC:DD:EE:01",
    allow_remote: true,
    is_self: false,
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
    mac_address: "AA:BB:CC:DD:EE:02",
    allow_remote: true,
    is_self: false,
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
    mac_address: "AA:BB:CC:DD:EE:03",
    allow_remote: true,
    is_self: false,
  },
];

export const DEFAULT_LOCAL_HOST: LocalHostState = {
  allow_remote: true,
  local_ip: "192.168.1.104",
  host_port: 47989,
  active_sessions: 0,
};

let browserServerUrl = DEFAULT_SERVER_URL;
let browserToken: string | null = null;
let browserUser: AuthSessionState["user"] = null;
let browserHostState: LocalHostState = { ...DEFAULT_LOCAL_HOST };

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function formatInvokeError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "操作失败，请稍后重试";
}

async function browserFetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const base = browserServerUrl.replace(/\/+$/, "");
  const headers = new Headers(init?.headers);
  if (!headers.has("Content-Type") && init?.body) {
    headers.set("Content-Type", "application/json");
  }
  if (browserToken && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${browserToken}`);
  }
  const resp = await fetch(`${base}${path}`, { ...init, headers });
  if (!resp.ok) {
    const payload = (await resp.json().catch(() => null)) as { error?: string } | null;
    throw new Error(payload?.error ?? `请求失败 (${resp.status})`);
  }
  return (await resp.json()) as T;
}

export async function fetchAuthState(): Promise<AuthSessionState> {
  if (!isTauriRuntime()) {
    return {
      authenticated: Boolean(browserToken && browserUser),
      server_url: browserServerUrl,
      user: browserUser ?? {
        user_id: "preview-user",
        account: "chenmo@linkpulse.local",
        display_name: "陈默",
      },
      connection_state: browserToken ? "connected" : "disconnected",
    };
  }
  return invoke<AuthSessionState>("get_auth_state");
}

export async function saveServerUrl(serverUrl: string): Promise<AuthSessionState> {
  if (!isTauriRuntime()) {
    browserServerUrl = serverUrl.trim().replace(/\/+$/, "") || DEFAULT_SERVER_URL;
    browserToken = null;
    browserUser = null;
    return fetchAuthState();
  }
  try {
    return await invoke<AuthSessionState>("set_server_url", { serverUrl });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function loginAccount(account: string, password: string): Promise<AuthResponse> {
  if (!isTauriRuntime()) {
    const auth = await browserFetchJson<AuthResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ account, password }),
    });
    browserToken = auth.access_token;
    browserUser = auth.user;
    return auth;
  }
  try {
    return await invoke<AuthResponse>("login_account", { account, password });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function registerAccount(
  account: string,
  password: string,
  displayName?: string
): Promise<AuthResponse> {
  const trimmedName = displayName?.trim() || null;
  if (!isTauriRuntime()) {
    const auth = await browserFetchJson<AuthResponse>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify({ account, password, display_name: trimmedName }),
    });
    browserToken = auth.access_token;
    browserUser = auth.user;
    return auth;
  }
  try {
    return await invoke<AuthResponse>("register_account", {
      account,
      password,
      displayName: trimmedName,
    });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function logoutAccount(): Promise<void> {
  if (!isTauriRuntime()) {
    browserToken = null;
    browserUser = null;
    return;
  }
  await invoke("logout_account");
}

export async function createQrLogin(): Promise<QrSessionCreateResponse> {
  if (!isTauriRuntime()) {
    return browserFetchJson<QrSessionCreateResponse>("/api/v1/auth/qr", { method: "POST" });
  }
  try {
    return await invoke<QrSessionCreateResponse>("create_qr_login");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function pollQrLogin(qrId: string): Promise<QrSessionStatusResponse> {
  if (!isTauriRuntime()) {
    const status = await browserFetchJson<QrSessionStatusResponse>(`/api/v1/auth/qr/${qrId}`);
    if (status.auth) {
      browserToken = status.auth.access_token;
      browserUser = status.auth.user;
    }
    return status;
  }
  try {
    return await invoke<QrSessionStatusResponse>("poll_qr_login", { qrId });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchDevices(): Promise<DeviceInfo[]> {
  if (!isTauriRuntime()) {
    if (browserToken) {
      try {
        return await browserFetchJson<DeviceInfo[]>("/api/v1/devices");
      } catch {
        return DEMO_DEVICES;
      }
    }
    return DEMO_DEVICES;
  }
  return invoke<DeviceInfo[]>("get_devices");
}

export async function refreshDevices(): Promise<DeviceInfo[]> {
  if (!isTauriRuntime()) {
    return fetchDevices();
  }
  try {
    return await invoke<DeviceInfo[]>("refresh_devices");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchLocalHostState(): Promise<LocalHostState> {
  if (!isTauriRuntime()) return browserHostState;
  return invoke<LocalHostState>("get_local_host_state");
}

export async function updateAllowRemote(allow: boolean): Promise<LocalHostState> {
  if (!isTauriRuntime()) {
    browserHostState = { ...browserHostState, allow_remote: allow };
    return browserHostState;
  }
  try {
    return await invoke<LocalHostState>("set_allow_remote", { allow });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchWinHostStatus(): Promise<WinHostStatus> {
  if (!isTauriRuntime()) {
    return {
      supported: false,
      apollo_installed: false,
      apollo_running: false,
      zero_pin_ready: false,
      needs_credentials: false,
      apollo_username: null,
      summary: "非 Windows 平台",
    };
  }
  return invoke<WinHostStatus>("get_win_host_status");
}

export async function recheckWinHost(): Promise<WinHostStatus> {
  if (!isTauriRuntime()) {
    return fetchWinHostStatus();
  }
  try {
    return await invoke<WinHostStatus>("recheck_win_host");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function saveApolloCredentials(
  username: string,
  password: string
): Promise<WinHostStatus> {
  if (!isTauriRuntime()) {
    return fetchWinHostStatus();
  }
  try {
    return await invoke<WinHostStatus>("save_apollo_credentials", { username, password });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchQualityPreset(): Promise<QualityPreset> {
  if (!isTauriRuntime()) return "original";
  return invoke<QualityPreset>("get_quality_preset");
}

export async function updateQualityPreset(quality: QualityPreset): Promise<QualityPreset> {
  if (!isTauriRuntime()) return quality;
  try {
    return await invoke<QualityPreset>("set_quality_preset", { quality });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function startRemoteSession(
  request: SessionRequest
): Promise<NativeSessionDescriptor> {
  if (!isTauriRuntime()) {
    return {
      session_id: "browser-preview",
      target_device_id: request.target_device_id,
      quality: request.quality,
      backend: "headless_prototype",
      view_only: request.view_only,
      virtual_display: request.virtual_display,
    };
  }
  try {
    return await invoke<NativeSessionDescriptor>("start_remote_session", { request });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function stopRemoteSession(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("stop_remote_session");
}

export async function sendWakeOnLan(deviceId: string): Promise<WakeDeviceResponse> {
  if (!isTauriRuntime()) {
    if (browserToken) {
      return browserFetchJson<WakeDeviceResponse>(`/api/v1/devices/${deviceId}/wake`, {
        method: "POST",
      });
    }
    return {
      target_device_id: deviceId,
      relayed_agents: 0,
      message: `已向 ${deviceId} 广播局域网 WOL 魔术包（预览模式）`,
    };
  }
  try {
    return await invoke<WakeDeviceResponse>("wake_device", { deviceId });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function subscribeEngineEvents(handlers: {
  onDevicesUpdated: (devices: DeviceInfo[]) => void;
  onHostStateUpdated: (host: LocalHostState) => void;
  onConnectionStateChanged: (state: ConnectionState) => void;
  onWolExecuted?: (payload: { target_device_id: string; mac_address: string }) => void;
  onSessionStatus?: (payload: {
    session_id: string;
    target_device_id: string;
    phase: string;
    message: string;
  }) => void;
  onSessionEnded?: (payload: {
    session_id: string;
    target_device_id: string;
    reason: string;
  }) => void;
  onWinHostStatus?: (status: WinHostStatus) => void;
  onHostNotice?: (message: string) => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }

  const unlisteners: UnlistenFn[] = await Promise.all([
    listen<DeviceInfo[]>("linkpulse://devices-updated", (event) => {
      handlers.onDevicesUpdated(event.payload);
    }),
    listen<LocalHostState>("linkpulse://host-state-updated", (event) => {
      handlers.onHostStateUpdated(event.payload);
    }),
    listen<ConnectionState>("linkpulse://connection-state", (event) => {
      handlers.onConnectionStateChanged(event.payload);
    }),
    listen<{ target_device_id: string; mac_address: string }>(
      "linkpulse://wol-executed",
      (event) => {
        handlers.onWolExecuted?.(event.payload);
      }
    ),
    listen<{
      session_id: string;
      target_device_id: string;
      phase: string;
      message: string;
    }>("linkpulse://session-status", (event) => {
      handlers.onSessionStatus?.(event.payload);
    }),
    listen<{
      session_id: string;
      target_device_id: string;
      reason: string;
    }>("linkpulse://session-ended", (event) => {
      handlers.onSessionEnded?.(event.payload);
    }),
    listen<WinHostStatus>("linkpulse://win-host-status", (event) => {
      handlers.onWinHostStatus?.(event.payload);
    }),
    listen<string>("linkpulse://host-notice", (event) => {
      handlers.onHostNotice?.(event.payload);
    }),
  ]);

  return () => {
    for (const unlisten of unlisteners) {
      unlisten();
    }
  };
}
