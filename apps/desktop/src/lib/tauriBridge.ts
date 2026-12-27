import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  FULL_CONTROL_PERMISSION,
  VIEW_ONLY_PERMISSION,
  type AuthResponse,
  type AuthSessionState,
  type ConnectionState,
  type DeviceInfo,
  type HostRuntimeStatus,
  type LanPairDecision,
  type LanPairIncomingEvent,
  type LanTrustCodeTicket,
  type LinkPulsePermission,
  type LocalHostState,
  type NativeSessionDescriptor,
  type PairedEngineClient,
  type PermissionKind,
  type PermissionPreset,
  type QrSessionCreateResponse,
  type QrSessionStatusResponse,
  type QualityPreset,
  type RemoteAuthPolicy,
  type SessionRequest,
  type TrustedHostRecord,
  type WakeDeviceResponse,
} from "../types";

export const DEFAULT_SERVER_URL = "http://127.0.0.1:8787";

export const DEMO_DEVICES: DeviceInfo[] = [
  {
    device_id: "workstation",
    name: "主力工作站",
    os: "windows",
    os_version: "Windows 11",
    status: "online",
    latency_ms: 3,
    connection_label: "3ms · 局域网直连",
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
      { type: "lan_ipv4", addr: "192.168.1.88:48189", priority: 100 },
      { type: "lan_ipv6", addr: "[fe80::1]:48189", priority: 90 },
    ],
    mac_address: "AA:BB:CC:DD:EE:01",
    allow_remote: true,
    is_self: false,
    is_trusted: true,
    trust_origin: "lan_otp_qr",
  },
  {
    device_id: "macbook",
    name: "MacBook Pro",
    os: "macos",
    os_version: "macOS Tahoe",
    status: "online",
    latency_ms: 5,
    connection_label: "5ms · 局域网直连",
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
    candidates: [{ type: "lan_ipv4", addr: "192.168.1.104:48189", priority: 100 }],
    mac_address: "AA:BB:CC:DD:EE:02",
    allow_remote: true,
    is_self: false,
    is_trusted: false,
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
    candidates: [{ type: "lan_ipv4", addr: "192.168.1.120:48189", priority: 100 }],
    mac_address: "AA:BB:CC:DD:EE:03",
    allow_remote: true,
    is_self: false,
    is_trusted: true,
    trust_origin: "lan_interactive",
  },
];

export const DEFAULT_LOCAL_HOST: LocalHostState = {
  allow_remote: true,
  local_ip: "192.168.1.104",
  host_port: 48189,
  active_sessions: 0,
  device_id: "local-host-preview",
  device_name: "本机设备",
};

const DEFAULT_PREVIEW_HOST_STATUS: HostRuntimeStatus = {
  contract_version: 1,
  support_level: "full_host",
  allow_remote: true,
  engine_installed: true,
  engine_running: true,
  view_only_enforced: false,
  active_sessions: 0,
  host_spki_sha256: "spki-4f8a92c1e6b3d07281a9c5e2f4b80123456789abcdef0123456789abcdef01",
  degradation: null,
  missing_permissions: [],
  capabilities: {
    contract_version: 1,
    support_level: "full_host",
    virtual_display: "ready",
    audio_capture: "wasapi_loopback",
    codecs: ["hevc", "av1", "h264"],
    supports_hevc_10bit: true,
    supports_av1: true,
    supports_yuv444: true,
    supports_sas: true,
    supports_per_client_virtual_display: true,
    max_width: 3840,
    max_height: 2160,
    max_fps: 120,
    stream_http_port: 48189,
    stream_https_port: 48184,
    lan_ctrl_port: 48191,
    rtsp_port: 48210,
    gpu_adapter: "硬件编码已就绪",
  },
  summary: "本机被控服务运行中 · 硬件编码与虚拟显示已就绪",
  updated_at: new Date().toISOString(),
};

let browserServerUrl = DEFAULT_SERVER_URL;
let browserToken: string | null = null;
let browserUser: AuthSessionState["user"] = null;
let browserDevices: DeviceInfo[] = [...DEMO_DEVICES];
let browserHostState: LocalHostState = { ...DEFAULT_LOCAL_HOST };
let browserHostStatus: HostRuntimeStatus = { ...DEFAULT_PREVIEW_HOST_STATUS };
let browserAuthPolicy: RemoteAuthPolicy = "lan_local_trust";
let browserTrustedClients: PairedEngineClient[] = [
  {
    uuid: "client-mbp-preview",
    name: "MacBook Pro",
    permission: { ...FULL_CONTROL_PERMISSION },
    always_use_virtual_display: true,
    connected: false,
    spki_sha256: "spki-98a1c3f4d7b2e601aabbccddeeff00112233445566778899aabbccddeeff00",
    paired_at: new Date().toISOString(),
  },
  {
    uuid: "client-ipad-preview",
    name: "iPad Pro",
    permission: { ...VIEW_ONLY_PERMISSION },
    always_use_virtual_display: false,
    connected: false,
    spki_sha256: "spki-21cd43fe65ba870911223344556677889900aabbccddeeff11223344556677",
    paired_at: new Date().toISOString(),
  },
];
let browserTrustedHosts: TrustedHostRecord[] = [
  {
    device_id: "workstation",
    name: "主力工作站",
    os: "windows",
    spki_sha256: "spki-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    origin: "lan_otp_qr",
    last_known_addr: "192.168.1.88",
    stream_http_port: 48189,
    stream_https_port: 48184,
    lan_ctrl_port: 48191,
    mac_address: "AA:BB:CC:DD:EE:01",
    trusted_at: new Date().toISOString(),
  },
  {
    device_id: "homepc",
    name: "家用主机",
    os: "windows",
    spki_sha256: "spki-aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
    origin: "lan_interactive",
    last_known_addr: "192.168.1.120",
    stream_http_port: 48189,
    stream_https_port: 48184,
    lan_ctrl_port: 48191,
    mac_address: "AA:BB:CC:DD:EE:03",
    trusted_at: new Date().toISOString(),
  },
];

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
      user: browserUser,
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
        return [...browserDevices];
      }
    }
    return [...browserDevices];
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
    browserHostStatus = {
      ...browserHostStatus,
      allow_remote: allow,
      engine_running: allow,
      active_sessions: allow ? browserHostStatus.active_sessions : 0,
      summary: allow
        ? "本机被控服务运行中 · 硬件编码与虚拟显示已就绪"
        : "已停止本机被控服务，当前仅主控模式",
      updated_at: new Date().toISOString(),
    };
    return browserHostState;
  }
  try {
    return await invoke<LocalHostState>("set_allow_remote", { allow });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchHostStatus(): Promise<HostRuntimeStatus> {
  if (!isTauriRuntime()) {
    return browserHostStatus;
  }
  try {
    return await invoke<HostRuntimeStatus>("get_host_status");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function recheckHost(): Promise<HostRuntimeStatus> {
  if (!isTauriRuntime()) {
    browserHostStatus = { ...browserHostStatus, updated_at: new Date().toISOString() };
    return browserHostStatus;
  }
  try {
    return await invoke<HostRuntimeStatus>("recheck_host");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function listTrustedClients(): Promise<PairedEngineClient[]> {
  if (!isTauriRuntime()) {
    return [...browserTrustedClients];
  }
  try {
    return await invoke<PairedEngineClient[]>("list_trusted_clients");
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function updateClientPermission(
  uuid: string,
  permission: LinkPulsePermission,
  alwaysUseVirtualDisplay: boolean
): Promise<void> {
  if (!isTauriRuntime()) {
    browserTrustedClients = browserTrustedClients.map((client) =>
      client.uuid === uuid
        ? { ...client, permission, always_use_virtual_display: alwaysUseVirtualDisplay }
        : client
    );
    return;
  }
  try {
    await invoke("update_client_permission", {
      uuid,
      permission,
      alwaysUseVirtualDisplay,
    });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function revokeClient(uuid: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserTrustedClients = browserTrustedClients.filter((client) => client.uuid !== uuid);
    return;
  }
  try {
    await invoke("revoke_client", { uuid });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function disconnectHostSession(uuid: string | null = null): Promise<void> {
  if (!isTauriRuntime()) {
    browserHostStatus = { ...browserHostStatus, active_sessions: 0 };
    return;
  }
  try {
    await invoke("disconnect_host_session", { uuid });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function openPermissionSettings(kind: PermissionKind): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke("open_permission_settings", { kind });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function fetchAuthPolicy(): Promise<RemoteAuthPolicy> {
  if (!isTauriRuntime()) return browserAuthPolicy;
  return invoke<RemoteAuthPolicy>("get_auth_policy");
}

export async function updateAuthPolicy(policy: RemoteAuthPolicy): Promise<RemoteAuthPolicy> {
  if (!isTauriRuntime()) {
    browserAuthPolicy = policy;
    return policy;
  }
  try {
    return await invoke<RemoteAuthPolicy>("set_auth_policy", { policy });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function listTrustedHosts(): Promise<TrustedHostRecord[]> {
  if (!isTauriRuntime()) {
    return [...browserTrustedHosts];
  }
  return invoke<TrustedHostRecord[]>("list_trusted_hosts");
}

export async function removeTrustedHost(deviceId: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserTrustedHosts = browserTrustedHosts.filter((h) => h.device_id !== deviceId);
    return;
  }
  try {
    await invoke("remove_trusted_host", { deviceId });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function createLanPairCode(
  preset: PermissionPreset = "full_control"
): Promise<LanTrustCodeTicket> {
  if (!isTauriRuntime()) {
    if (!browserHostState.allow_remote) {
      throw new Error("请先开启「允许本机被远程」后再生成局域网信任配对码");
    }
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const spki =
      browserHostStatus.host_spki_sha256 ??
      "spki-4f8a92c1e6b3d07281a9c5e2f4b80123456789abcdef0123456789abcdef01";
    return {
      code,
      qr_uri: `linkpulse://pair?v=1&id=${browserHostState.device_id ?? "local"}&ip=${browserHostState.local_ip}&cp=48191&code=${code}&fp=${spki}`,
      host_device_id: browserHostState.device_id ?? "local",
      host_spki_sha256: spki,
      permission: preset === "view_only" ? { ...VIEW_ONLY_PERMISSION } : { ...FULL_CONTROL_PERMISSION },
      expires_at: new Date(Date.now() + 180_000).toISOString(),
    };
  }
  try {
    return await invoke<LanTrustCodeTicket>("create_lan_pair_code", { preset });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function redeemLanPairCode(
  code: string,
  targetAddr?: string
): Promise<TrustedHostRecord> {
  if (!isTauriRuntime()) {
    const cleanAddr = targetAddr?.trim() || "192.168.1.90";
    const record: TrustedHostRecord = {
      device_id: `lan-${cleanAddr.replace(/[^0-9a-zA-Z]/g, "-")}`,
      name: `局域网主机 (${cleanAddr})`,
      os: "windows",
      spki_sha256: "spki-preview-0123456789abcdef",
      origin: "lan_otp_qr",
      last_known_addr: cleanAddr,
      stream_http_port: 48189,
      stream_https_port: 48184,
      lan_ctrl_port: 48191,
      trusted_at: new Date().toISOString(),
    };
    browserTrustedHosts = [
      ...browserTrustedHosts.filter((h) => h.device_id !== record.device_id),
      record,
    ];
    const previewDevice: DeviceInfo = {
      device_id: record.device_id,
      name: record.name,
      os: record.os,
      os_version: "Windows 11",
      status: "online",
      latency_ms: 4,
      connection_label: "4ms · 局域网直连",
      display_label: "2560×1440 60Hz",
      codec_label: "HEVC 硬件",
      capabilities: {
        os: record.os,
        max_resolution: "2560x1440",
        max_fps: 60,
        codecs: ["hevc", "h264"],
        chroma_444: true,
        virtual_display: record.os === "windows",
      },
      candidates: [
        { type: "lan_ipv4", addr: `${cleanAddr}:48189`, priority: 100 },
      ],
      allow_remote: true,
      is_self: false,
      is_trusted: true,
      trust_origin: "lan_otp_qr",
      spki_sha256: record.spki_sha256,
    };
    browserDevices = [
      ...browserDevices.filter((d) => d.device_id !== previewDevice.device_id),
      previewDevice,
    ];
    return record;
  }
  try {
    return await invoke<TrustedHostRecord>("redeem_lan_pair_code", {
      targetAddr: targetAddr?.trim() || null,
      code,
    });
  } catch (err) {
    throw new Error(formatInvokeError(err));
  }
}

export async function respondLanPair(
  requestId: string,
  decision: LanPairDecision
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke("respond_lan_pair", { requestId, decision });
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
  onHostRuntimeStatus?: (status: HostRuntimeStatus) => void;
  onHostNotice?: (message: string) => void;
  onLanPairIncoming?: (request: LanPairIncomingEvent) => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }

  const registrations: Array<Promise<UnlistenFn>> = [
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
    listen<HostRuntimeStatus>("linkpulse://host-runtime-status", (event) => {
      handlers.onHostRuntimeStatus?.(event.payload);
    }),
    listen<string>("linkpulse://host-notice", (event) => {
      handlers.onHostNotice?.(event.payload);
    }),
    listen<LanPairIncomingEvent>("linkpulse://lan-pair-incoming", (event) => {
      handlers.onLanPairIncoming?.(event.payload);
    }),
  ];

  const settled = await Promise.allSettled(registrations);
  const unlisteners: UnlistenFn[] = [];
  let firstError: unknown = null;

  for (const outcome of settled) {
    if (outcome.status === "fulfilled") {
      unlisteners.push(outcome.value);
    } else if (firstError === null) {
      firstError = outcome.reason;
    }
  }

  const cleanupAll = () => {
    for (const unlisten of unlisteners) {
      try {
        unlisten();
      } catch {
        // Ignore already-removed listener errors on teardown.
      }
    }
  };

  if (firstError !== null) {
    cleanupAll();
    throw firstError;
  }

  return cleanupAll;
}
