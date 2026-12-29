import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  DEFAULT_TOOL_CAPABILITIES,
  FULL_CONTROL_PERMISSION,
  SESSION_PERMISSION_VIEW_ONLY,
  TOOL_PERMISSION_NONE,
  VIEW_ONLY_PERMISSION,
  type AssistCodeMode,
  type AssistCodeTicket,
  type AssistDeviceIdentity,
  type AssistRedeemRequest,
  type AssistRedeemResponse,
  type AuthResponse,
  type AuthSessionState,
  type ClientLockStatus,
  type ClipboardFileDescriptor,
  type ClipboardStateSnapshot,
  type ConnectionState,
  type DesktopPreferences,
  type DeviceInfo,
  type DeviceRemarkRecord,
  type DeviceRemarkRequest,
  type HostControlledSnapshot,
  type HostRuntimeStatus,
  type LanPairDecision,
  type LanPairIncomingEvent,
  type LanTrustCodeTicket,
  type LinkPulsePermission,
  type LocalHostState,
  type MacPermissionStatus,
  type NativeSessionDescriptor,
  type PairedEngineClient,
  type PartnerFavorite,
  type PermissionKind,
  type PermissionPreset,
  type PortForwardRule,
  type QrSessionConfirmResponse,
  type QrSessionCreateResponse,
  type QrSessionStatusResponse,
  type QualityPreset,
  type RemoteAuthPolicy,
  type RemoteDirEntry,
  type SessionEndedEvent,
  type SessionGrant,
  type SessionPermission,
  type SessionRequest,
  type SessionStatusEvent,
  type TerminalOpenRequest,
  type TerminalSessionInfo,
  type ToolPermission,
  type TransferItem,
  type TransferRequest,
  type TrustedHostRecord,
  type WakeDeviceResponse,
  type WolExecutedEvent,
} from "../types";

export interface HostToolConsentOption {
  key: keyof ToolPermission;
  label: string;
  description: string;
}

/** Canonical host-side least-privilege tool consent toggles (C03). */
export const HOST_TOOL_CONSENT_OPTIONS: readonly HostToolConsentOption[] = [
  {
    key: "clipboard_read",
    label: "剪贴板读取",
    description: "允许对方读取本机剪贴板内容",
  },
  {
    key: "clipboard_write",
    label: "剪贴板写入",
    description: "允许对方写入本机剪贴板内容",
  },
  {
    key: "file_upload",
    label: "文件上传",
    description: "允许对方上传文件至本机接收目录",
  },
  {
    key: "file_download",
    label: "文件下载",
    description: "允许对方从本机下载文件",
  },
  {
    key: "terminal",
    label: "远程终端",
    description: "允许对方打开普通用户远程终端",
  },
  {
    key: "port_mapping",
    label: "端口映射",
    description: "允许对方建立本机 TCP 端口转发",
  },
] as const;

/** Normalizes an optional tool permission object to a clean 6-key least-privilege copy. */
export function normalizeToolPermission(
  toolPermission?: Partial<ToolPermission> | null
): ToolPermission {
  return {
    clipboard_read: Boolean(toolPermission?.clipboard_read),
    clipboard_write: Boolean(toolPermission?.clipboard_write),
    file_upload: Boolean(toolPermission?.file_upload),
    file_download: Boolean(toolPermission?.file_download),
    terminal: Boolean(toolPermission?.terminal),
    port_mapping: Boolean(toolPermission?.port_mapping),
  };
}

/** Normalizes a controller SPKI SHA-256 fingerprint for map lookup and IPC payloads. */
export function normalizeControllerSpki(spki: string | null | undefined): string | null {
  if (typeof spki !== "string") return null;
  const normalized = spki.trim().toLowerCase();
  return normalized.length > 0 ? normalized : null;
}

/** Matches Rust `ControllerToolConsentPatch` in `apps/desktop/src-tauri/src/business_commands.rs`. */
export interface ControllerToolConsentPatch {
  controller_spki_sha256: string;
  tools: ToolPermission;
}

export type DesktopPrefsUpdatePatch = Partial<DesktopPreferences> & {
  controller_tool_consent?: ControllerToolConsentPatch | ControllerToolConsentPatch[];
};

export const DEFAULT_SERVER_URL = "http://127.0.0.1:8787";

/** All 34 existing Tauri commands registered in `apps/desktop/src-tauri/src/lib.rs`. */
export const EXISTING_TAURI_COMMANDS = [
  "get_auth_state",
  "set_server_url",
  "register_account",
  "login_account",
  "logout_account",
  "create_qr_login",
  "poll_qr_login",
  "confirm_qr_login",
  "get_devices",
  "refresh_devices",
  "get_local_host_state",
  "set_allow_remote",
  "get_host_status",
  "get_host_controlled_state",
  "recheck_host",
  "list_trusted_clients",
  "update_client_permission",
  "revoke_client",
  "disconnect_host_session",
  "send_host_sas",
  "open_permission_settings",
  "get_auth_policy",
  "set_auth_policy",
  "list_trusted_hosts",
  "remove_trusted_host",
  "create_lan_pair_code",
  "redeem_lan_pair_code",
  "respond_lan_pair",
  "get_quality_preset",
  "set_quality_preset",
  "get_active_session",
  "start_remote_session",
  "stop_remote_session",
  "wake_device",
] as const;

/** macOS-only TCC privacy permission & relaunch Tauri commands registered in `lib.rs`. */
export const MAC_PERMISSION_TAURI_COMMANDS = [
  "get_mac_permission_status",
  "request_mac_permissions",
  "relaunch_app",
] as const;

/** Frozen v3 Tauri IPC commands for Wave 2 business modules & preferences. */
export const V3_TAURI_COMMANDS = [
  "terminal_open",
  "terminal_write",
  "terminal_resize",
  "terminal_close",
  "port_forward_list",
  "port_forward_upsert",
  "port_forward_remove",
  "clipboard_get_state",
  "clipboard_sync_text",
  "clipboard_offer_files",
  "clipboard_request_files",
  "file_transfer_list_dir",
  "file_transfer_list_queue",
  "file_transfer_start",
  "file_transfer_pause",
  "file_transfer_resume",
  "file_transfer_cancel",
  "assist_get_identity",
  "assist_set_config",
  "assist_create_ticket",
  "assist_redeem",
  "assist_revoke_ticket",
  "favorite_list",
  "favorite_add",
  "favorite_remove",
  "device_remark_list",
  "device_remark_set",
  "device_remark_remove",
  "desktop_prefs_get",
  "desktop_prefs_update",
  "client_lock_status",
  "client_lock_set_password",
  "client_lock_verify",
  "client_lock_clear",
  "client_lock_now",
] as const;

/** All 10 real engine events emitted by the desktop Rust backend. */
export const ENGINE_EVENT_NAMES = [
  "linkpulse://devices-updated",
  "linkpulse://host-state-updated",
  "linkpulse://connection-state",
  "linkpulse://wol-executed",
  "linkpulse://session-status",
  "linkpulse://session-ended",
  "linkpulse://host-runtime-status",
  "linkpulse://host-controlled-state",
  "linkpulse://host-notice",
  "linkpulse://lan-pair-incoming",
] as const;

export type BridgeErrorCode =
  | "command_unavailable"
  | "client_locked"
  | "unauthorized"
  | "revoked"
  | "not_supported_in_preview"
  | "invoke_failed";

export class TauriBridgeError extends Error {
  readonly code: BridgeErrorCode;
  readonly command: string;
  readonly cause?: unknown;

  constructor(
    command: string,
    code: BridgeErrorCode,
    message: string,
    cause?: unknown
  ) {
    super(message);
    this.name = "TauriBridgeError";
    this.command = command;
    this.code = code;
    this.cause = cause;
  }

  get unavailable(): boolean {
    return this.code === "command_unavailable";
  }

  get locked(): boolean {
    return this.code === "client_locked";
  }
}

export function isTauriBridgeError(err: unknown): err is TauriBridgeError {
  return err instanceof TauriBridgeError;
}

export function isClientLockCorruptedError(err: unknown): boolean {
  const raw = formatInvokeError(err);
  const lower = raw.toLowerCase();
  return (
    raw.includes("锁定状态文件损坏") ||
    raw.includes("锁定文件损坏") ||
    raw.includes("已按安全策略保持锁定") ||
    lower.includes("lock file corrupted") ||
    lower.includes("client_lock_corrupted")
  );
}

export function isClientLockedError(err: unknown): boolean {
  if (err instanceof TauriBridgeError && err.code === "client_locked") {
    return true;
  }
  if (isClientLockCorruptedError(err)) {
    return true;
  }
  const raw = formatInvokeError(err);
  const lower = raw.toLowerCase();
  return (
    raw.includes("客户端当前已锁定") ||
    raw.includes("请先输入锁定密码解锁") ||
    raw.includes("客户端已锁定") ||
    lower.includes("client is locked") ||
    lower.includes("client_locked")
  );
}

type ClientLockRejectionListener = (error: TauriBridgeError) => void;
const clientLockRejectionListeners = new Set<ClientLockRejectionListener>();

/** Subscribes to Rust backend lock-rejection errors returned by any Tauri IPC call. */
export function onClientLockRejected(listener: ClientLockRejectionListener): () => void {
  clientLockRejectionListeners.add(listener);
  return () => {
    clientLockRejectionListeners.delete(listener);
  };
}

function notifyClientLockRejected(error: TauriBridgeError): void {
  for (const listener of clientLockRejectionListeners) {
    try {
      listener(error);
    } catch {
      // Never let listener failure mask the original IPC error.
    }
  }
}

type ClientLockStatusListener = (status: ClientLockStatus) => void;
const clientLockStatusListeners = new Set<ClientLockStatusListener>();

/** Subscribes to authoritative `ClientLockStatus` updates returned by lock IPC commands. */
export function onClientLockStatusUpdated(listener: ClientLockStatusListener): () => void {
  clientLockStatusListeners.add(listener);
  return () => {
    clientLockStatusListeners.delete(listener);
  };
}

function notifyClientLockStatusUpdated(status: ClientLockStatus): void {
  for (const listener of clientLockStatusListeners) {
    try {
      listener(status);
    } catch {
      // Never break IPC callers on listener errors.
    }
  }
}

export interface StartRemoteSessionOptions {
  /** Redeemed or server-issued session grant consumed directly by the backend. */
  sessionGrant?: SessionGrant | null;
  /** Optional assist ticket ID associated with a redeemed temporary-assist grant. */
  assistId?: string | null;
  /** Optional target host SPKI fingerprint bound to the redeemed assist session. */
  targetSpkiSha256?: string | null;
}

let lastRedeemedAssistCache: AssistRedeemResponse | null = null;
const redeemedAssistBySessionId = new Map<string, AssistRedeemResponse>();

function rememberRedeemedAssist(response: AssistRedeemResponse): void {
  lastRedeemedAssistCache = response;
  if (response.grant?.session_id) {
    if (redeemedAssistBySessionId.size >= 32) {
      const oldest = redeemedAssistBySessionId.keys().next().value;
      if (oldest !== undefined) {
        redeemedAssistBySessionId.delete(oldest);
      }
    }
    redeemedAssistBySessionId.set(response.grant.session_id, response);
  }
}

/** Returns the most recently redeemed assist response matching a session ID or target device ID. */
export function getLastRedeemedAssist(
  sessionIdOrTarget?: string | null
): AssistRedeemResponse | null {
  const key = sessionIdOrTarget?.trim();
  if (key) {
    const bySession = redeemedAssistBySessionId.get(key);
    if (bySession) return bySession;
    if (lastRedeemedAssistCache?.target_device_id === key) {
      return lastRedeemedAssistCache;
    }
    return null;
  }
  return lastRedeemedAssistCache;
}

/** Clears cached assist redemption metadata (used on disconnect/logout/tests). */
export function clearLastRedeemedAssist(sessionId?: string | null): void {
  if (sessionId) {
    redeemedAssistBySessionId.delete(sessionId);
    if (lastRedeemedAssistCache?.grant.session_id === sessionId) {
      lastRedeemedAssistCache = null;
    }
    return;
  }
  lastRedeemedAssistCache = null;
  redeemedAssistBySessionId.clear();
}

export function isCommandUnavailableError(err: unknown): boolean {
  if (err instanceof TauriBridgeError) {
    return err.code === "command_unavailable";
  }
  const msg = formatInvokeError(err).toLowerCase();
  return (
    (msg.includes("command ") && msg.includes(" not found")) ||
    msg.includes("unknown command") ||
    msg.includes("not implemented") ||
    msg.includes("尚未实现") ||
    msg.includes("尚未启用")
  );
}

export type GracefulResult<T> =
  | { ok: true; value: T; unavailable: false; error: null }
  | { ok: false; value: T; unavailable: boolean; error: TauriBridgeError };

/**
 * Wraps read-only optional v3 queries so callers can gracefully degrade when a
 * Wave 2 command is not yet registered in the native binary without ever faking
 * success or hiding errors.
 */
export async function callWithGracefulDegradation<T>(
  command: string,
  task: () => Promise<T>,
  fallback: T
): Promise<GracefulResult<T>> {
  try {
    const value = await task();
    return { ok: true, value, unavailable: false, error: null };
  } catch (err) {
    const bridgeErr =
      err instanceof TauriBridgeError
        ? err
        : new TauriBridgeError(
            command,
            isCommandUnavailableError(err) ? "command_unavailable" : "invoke_failed",
            formatInvokeError(err),
            err
          );
    return {
      ok: false,
      value: fallback,
      unavailable: bridgeErr.unavailable,
      error: bridgeErr,
    };
  }
}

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

/**
 * Dedicated deterministic controller client SPKI used ONLY in pure browser dev
 * preview (`!isTauriRuntime()`). Strictly distinct from `DEFAULT_PREVIEW_HOST_STATUS.host_spki_sha256`
 * and any preview trusted host/client SPKI; NEVER sent in Tauri desktop runtime.
 */
export const PREVIEW_CONTROLLER_SPKI_SHA256 =
  "spki-c7e9b3a15d82406f9a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f";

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
    tools: { ...DEFAULT_TOOL_CAPABILITIES },
  },
  summary: "本机被控服务运行中 · 硬件编码与虚拟显示已就绪",
  updated_at: new Date().toISOString(),
};

const DEFAULT_PREVIEW_DESKTOP_PREFS: DesktopPreferences = {
  theme: "light",
  close_to_tray: true,
  close_action: "hide_to_tray",
  auto_start: false,
  prevent_sleep_when_hosted: true,
  allow_wol: true,
  auto_update: true,
  drag_file_send_float: true,
  detect_clipboard_device_id: false,
  receive_dir: "~/Downloads/LinkPulse",
  allow_assist: true,
  allow_same_account: true,
  allow_assist_file_transfer: false,
  assist_code_mode: "temporary",
  proxy_protocol: "none",
  proxy_host: "127.0.0.1",
  proxy_port: null,
  shortcuts: [],
  local_only_keys: [],
  win_key_map: "Command",
  alt_key_map: "Option",
};

// Pure browser dev preview state (NEVER read or written when `isTauriRuntime()` is true).
let browserServerUrl = DEFAULT_SERVER_URL;
let browserToken: string | null = null;
let browserUser: AuthSessionState["user"] = null;
let browserDevices: DeviceInfo[] = [...DEMO_DEVICES];
let browserHostState: LocalHostState = { ...DEFAULT_LOCAL_HOST };
let browserHostStatus: HostRuntimeStatus = {
  ...DEFAULT_PREVIEW_HOST_STATUS,
  capabilities: {
    ...DEFAULT_PREVIEW_HOST_STATUS.capabilities,
    tools: { ...DEFAULT_TOOL_CAPABILITIES },
  },
};
let browserAuthPolicy: RemoteAuthPolicy = "same_account_preferred";
let browserQualityPreset: QualityPreset = "original";
let browserActiveSession: NativeSessionDescriptor | null = null;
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
let browserPortRules: Record<string, PortForwardRule[]> = {};
let browserTransfers: TransferItem[] = [];
let browserClipboardState: ClipboardStateSnapshot = {
  enabled: false,
  last_seq: 0,
  last_text_sha256: null,
  pending_files: [],
};
let browserAssistIdentity: AssistDeviceIdentity = {
  device_id: "local-host-preview",
  nine_digit_code: "641730578",
  spki_sha256: DEFAULT_PREVIEW_HOST_STATUS.host_spki_sha256 ?? null,
  allow_assist: true,
  code_mode: "temporary",
};
let browserAssistTicket: AssistCodeTicket | null = null;
let browserFavorites: PartnerFavorite[] = [];
let browserDeviceRemarks: Record<string, string> = {};
let browserDesktopPrefs: DesktopPreferences = { ...DEFAULT_PREVIEW_DESKTOP_PREFS };
let browserControllerToolConsent: Record<string, ToolPermission> = {};
let browserClientLockStatus: ClientLockStatus = {
  enabled: false,
  locked: false,
  algorithm: "none",
  updated_at: null,
};
let browserPreviewLockToken: string | null = null;

/** Resets browser-only preview memory (useful in tests; never affects Tauri runtime). */
export function resetBrowserPreviewState(): void {
  browserServerUrl = DEFAULT_SERVER_URL;
  browserToken = null;
  browserUser = null;
  browserDevices = [...DEMO_DEVICES];
  browserHostState = { ...DEFAULT_LOCAL_HOST };
  browserHostStatus = {
    ...DEFAULT_PREVIEW_HOST_STATUS,
    capabilities: {
      ...DEFAULT_PREVIEW_HOST_STATUS.capabilities,
      tools: { ...DEFAULT_TOOL_CAPABILITIES },
    },
    updated_at: new Date().toISOString(),
  };
  browserAuthPolicy = "same_account_preferred";
  browserQualityPreset = "original";
  browserActiveSession = null;
  browserPortRules = {};
  browserTransfers = [];
  browserClipboardState = {
    enabled: false,
    last_seq: 0,
    last_text_sha256: null,
    pending_files: [],
  };
  browserAssistIdentity = {
    device_id: "local-host-preview",
    nine_digit_code: "641730578",
    spki_sha256: DEFAULT_PREVIEW_HOST_STATUS.host_spki_sha256 ?? null,
    allow_assist: true,
    code_mode: "temporary",
  };
  browserAssistTicket = null;
  browserFavorites = [];
  browserDeviceRemarks = {};
  browserDesktopPrefs = { ...DEFAULT_PREVIEW_DESKTOP_PREFS };
  browserControllerToolConsent = {};
  browserClientLockStatus = {
    enabled: false,
    locked: false,
    algorithm: "none",
    updated_at: null,
  };
  browserPreviewLockToken = null;
  clearLastRedeemedAssist();
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function formatInvokeError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "操作失败，请稍后重试";
}

function classifyBridgeError(
  command: string,
  err: unknown,
  unavailableHint?: string
): TauriBridgeError {
  if (err instanceof TauriBridgeError) {
    return err;
  }
  const raw = formatInvokeError(err);
  const lower = raw.toLowerCase();
  if (
    (lower.includes("command ") && lower.includes(" not found")) ||
    lower.includes("unknown command") ||
    lower.includes("not implemented") ||
    raw.includes("尚未实现") ||
    raw.includes("尚未启用")
  ) {
    return new TauriBridgeError(
      command,
      "command_unavailable",
      unavailableHint ?? `接口 ${command} 当前未在本地客户端启用`,
      err
    );
  }
  if (isClientLockedError(raw)) {
    const lockedErr = new TauriBridgeError(command, "client_locked", raw, err);
    notifyClientLockRejected(lockedErr);
    return lockedErr;
  }
  if (
    lower.includes("revoked") ||
    raw.includes("已撤销") ||
    raw.includes("撤销")
  ) {
    return new TauriBridgeError(command, "revoked", raw, err);
  }
  if (
    lower.includes("unauthorized") ||
    lower.includes("forbidden") ||
    lower.includes("permission denied") ||
    raw.includes("未授权") ||
    raw.includes("未授予")
  ) {
    return new TauriBridgeError(command, "unauthorized", raw, err);
  }
  return new TauriBridgeError(command, "invoke_failed", raw, err);
}

/**
 * Strictly executes a real Tauri IPC command when inside the desktop runtime.
 * Never swallows errors or fabricates success responses.
 */
async function invokeTauriCommand<T>(
  command: string,
  args?: Record<string, unknown>,
  unavailableHint?: string
): Promise<T> {
  try {
    if (args !== undefined) {
      return await invoke<T>(command, args);
    }
    return await invoke<T>(command);
  } catch (err) {
    throw classifyBridgeError(command, err, unavailableHint);
  }
}

function generateLocalId(prefix: string): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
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

// ---------------------------------------------------------------------------
// Existing 33 Tauri Commands (Complete 1:1 Bridge)
// ---------------------------------------------------------------------------

export async function fetchAuthState(): Promise<AuthSessionState> {
  if (!isTauriRuntime()) {
    return {
      authenticated: Boolean(browserToken && browserUser),
      server_url: browserServerUrl,
      user: browserUser,
      connection_state: browserToken ? "connected" : "disconnected",
    };
  }
  return invokeTauriCommand<AuthSessionState>("get_auth_state");
}

export async function saveServerUrl(serverUrl: string): Promise<AuthSessionState> {
  if (!isTauriRuntime()) {
    browserServerUrl = serverUrl.trim().replace(/\/+$/, "") || DEFAULT_SERVER_URL;
    browserToken = null;
    browserUser = null;
    return fetchAuthState();
  }
  return invokeTauriCommand<AuthSessionState>("set_server_url", { serverUrl });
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
  return invokeTauriCommand<AuthResponse>("login_account", { account, password });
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
  return invokeTauriCommand<AuthResponse>("register_account", {
    account,
    password,
    displayName: trimmedName,
  });
}

export async function logoutAccount(): Promise<void> {
  if (!isTauriRuntime()) {
    browserToken = null;
    browserUser = null;
    browserActiveSession = null;
    return;
  }
  await invokeTauriCommand<void>("logout_account");
}

export async function createQrLogin(): Promise<QrSessionCreateResponse> {
  if (!isTauriRuntime()) {
    return browserFetchJson<QrSessionCreateResponse>("/api/v1/auth/qr", { method: "POST" });
  }
  return invokeTauriCommand<QrSessionCreateResponse>("create_qr_login");
}

export async function pollQrLogin(qrId: string): Promise<QrSessionStatusResponse> {
  if (!isTauriRuntime()) {
    const status = await browserFetchJson<QrSessionStatusResponse>(
      `/api/v1/auth/qr/${encodeURIComponent(qrId)}`
    );
    if (status.auth) {
      browserToken = status.auth.access_token;
      browserUser = status.auth.user;
    }
    return status;
  }
  return invokeTauriCommand<QrSessionStatusResponse>("poll_qr_login", { qrId });
}

export async function confirmQrLogin(qrId: string): Promise<QrSessionConfirmResponse> {
  if (!isTauriRuntime()) {
    return browserFetchJson<QrSessionConfirmResponse>(
      `/api/v1/auth/qr/${encodeURIComponent(qrId)}/confirm`,
      { method: "POST" }
    );
  }
  return invokeTauriCommand<QrSessionConfirmResponse>("confirm_qr_login", { qrId });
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
  return invokeTauriCommand<DeviceInfo[]>("get_devices");
}

export async function refreshDevices(): Promise<DeviceInfo[]> {
  if (!isTauriRuntime()) {
    return fetchDevices();
  }
  return invokeTauriCommand<DeviceInfo[]>("refresh_devices");
}

export async function fetchLocalHostState(): Promise<LocalHostState> {
  if (!isTauriRuntime()) return { ...browserHostState };
  return invokeTauriCommand<LocalHostState>("get_local_host_state");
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
    return { ...browserHostState };
  }
  return invokeTauriCommand<LocalHostState>("set_allow_remote", { allow });
}

export async function fetchHostStatus(): Promise<HostRuntimeStatus> {
  if (!isTauriRuntime()) {
    return { ...browserHostStatus };
  }
  return invokeTauriCommand<HostRuntimeStatus>("get_host_status");
}

export async function getHostControlledState(): Promise<HostControlledSnapshot> {
  if (!isTauriRuntime()) {
    return {
      active_sessions: browserHostStatus.active_sessions,
      controllers: [],
      started_at_ms: null,
    };
  }
  return invokeTauriCommand<HostControlledSnapshot>("get_host_controlled_state");
}

export async function recheckHost(): Promise<HostRuntimeStatus> {
  if (!isTauriRuntime()) {
    browserHostStatus = { ...browserHostStatus, updated_at: new Date().toISOString() };
    return { ...browserHostStatus };
  }
  return invokeTauriCommand<HostRuntimeStatus>("recheck_host");
}

export async function listTrustedClients(): Promise<PairedEngineClient[]> {
  if (!isTauriRuntime()) {
    return [...browserTrustedClients];
  }
  return invokeTauriCommand<PairedEngineClient[]>("list_trusted_clients");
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
  await invokeTauriCommand<void>("update_client_permission", {
    uuid,
    permission,
    alwaysUseVirtualDisplay,
  });
}

export async function revokeClient(uuid: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserTrustedClients = browserTrustedClients.filter((client) => client.uuid !== uuid);
    return;
  }
  await invokeTauriCommand<void>("revoke_client", { uuid });
}

export async function disconnectHostSession(uuid: string | null = null): Promise<void> {
  if (!isTauriRuntime()) {
    browserHostStatus = { ...browserHostStatus, active_sessions: 0 };
    return;
  }
  await invokeTauriCommand<void>("disconnect_host_session", { uuid });
}

export async function sendHostSas(): Promise<void> {
  if (!isTauriRuntime()) {
    if (!browserHostState.allow_remote) {
      throw new TauriBridgeError(
        "send_host_sas",
        "not_supported_in_preview",
        "本机被控服务未开启，无法发送安全注意序列 (Ctrl+Alt+Del)"
      );
    }
    return;
  }
  await invokeTauriCommand<void>("send_host_sas");
}

export async function openPermissionSettings(kind: PermissionKind): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauriCommand<void>("open_permission_settings", { kind });
}

export async function getMacPermissionStatus(): Promise<MacPermissionStatus> {
  if (!isTauriRuntime()) {
    return {
      is_macos: false,
      host_eligible: false,
      os_major: 0,
      os_minor: 0,
      os_patch: 0,
      accessibility_granted: false,
      screen_recording_granted: false,
      screen_recording_may_need_restart: false,
      running_in_app_bundle: false,
      bundle_id: null,
      executable_path: null,
    };
  }
  return invokeTauriCommand<MacPermissionStatus>("get_mac_permission_status");
}

export async function requestMacPermissions(
  kinds: PermissionKind[] = [],
  openSettings = false
): Promise<MacPermissionStatus> {
  if (!isTauriRuntime()) {
    return getMacPermissionStatus();
  }
  return invokeTauriCommand<MacPermissionStatus>("request_mac_permissions", {
    kinds,
    openSettings,
  });
}

export async function relaunchApp(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauriCommand<void>("relaunch_app");
}

export async function fetchAuthPolicy(): Promise<RemoteAuthPolicy> {
  if (!isTauriRuntime()) return browserAuthPolicy;
  return invokeTauriCommand<RemoteAuthPolicy>("get_auth_policy");
}

export async function updateAuthPolicy(policy: RemoteAuthPolicy): Promise<RemoteAuthPolicy> {
  if (!isTauriRuntime()) {
    browserAuthPolicy = policy;
    return policy;
  }
  return invokeTauriCommand<RemoteAuthPolicy>("set_auth_policy", { policy });
}

export async function listTrustedHosts(): Promise<TrustedHostRecord[]> {
  if (!isTauriRuntime()) {
    return [...browserTrustedHosts];
  }
  return invokeTauriCommand<TrustedHostRecord[]>("list_trusted_hosts");
}

export async function removeTrustedHost(deviceId: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserTrustedHosts = browserTrustedHosts.filter((h) => h.device_id !== deviceId);
    return;
  }
  await invokeTauriCommand<void>("remove_trusted_host", { deviceId });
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
      permission:
        preset === "view_only" ? { ...VIEW_ONLY_PERMISSION } : { ...FULL_CONTROL_PERMISSION },
      expires_at: new Date(Date.now() + 180_000).toISOString(),
    };
  }
  return invokeTauriCommand<LanTrustCodeTicket>("create_lan_pair_code", { preset });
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
      candidates: [{ type: "lan_ipv4", addr: `${cleanAddr}:48189`, priority: 100 }],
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
  return invokeTauriCommand<TrustedHostRecord>("redeem_lan_pair_code", {
    targetAddr: targetAddr?.trim() || null,
    code,
  });
}

export async function respondLanPair(
  requestId: string,
  decision: LanPairDecision,
  toolPermission?: ToolPermission | null
): Promise<void> {
  const effectiveToolPermission: ToolPermission =
    decision.action === "reject"
      ? { ...TOOL_PERMISSION_NONE }
      : normalizeToolPermission(toolPermission);
  if (!isTauriRuntime()) return;
  await invokeTauriCommand<void>("respond_lan_pair", {
    requestId,
    decision,
    toolPermission: effectiveToolPermission,
    tool_permission: effectiveToolPermission,
  });
}

export async function fetchQualityPreset(): Promise<QualityPreset> {
  if (!isTauriRuntime()) return browserQualityPreset;
  return invokeTauriCommand<QualityPreset>("get_quality_preset");
}

export async function updateQualityPreset(quality: QualityPreset): Promise<QualityPreset> {
  if (!isTauriRuntime()) {
    browserQualityPreset = quality;
    return quality;
  }
  return invokeTauriCommand<QualityPreset>("set_quality_preset", { quality });
}

export async function getActiveSession(): Promise<NativeSessionDescriptor | null> {
  if (!isTauriRuntime()) {
    return browserActiveSession ? { ...browserActiveSession } : null;
  }
  return invokeTauriCommand<NativeSessionDescriptor | null>("get_active_session");
}

export async function startRemoteSession(
  request: SessionRequest,
  options?: StartRemoteSessionOptions
): Promise<NativeSessionDescriptor> {
  const grant = options?.sessionGrant ?? null;
  const cachedAssist = grant
    ? getLastRedeemedAssist(grant.session_id) ?? getLastRedeemedAssist(request.target_device_id)
    : null;
  const matchedCachedAssist =
    cachedAssist &&
    cachedAssist.target_device_id === request.target_device_id &&
    (!grant || cachedAssist.grant.session_id === grant.session_id)
      ? cachedAssist
      : null;
  const assistId = options?.assistId?.trim() || matchedCachedAssist?.assist_id || null;
  const targetSpki =
    options?.targetSpkiSha256?.trim() || matchedCachedAssist?.target_spki_sha256 || null;
  const effectiveRequest: SessionRequest =
    grant && !request.requested_permissions
      ? {
          ...request,
          requested_permissions: {
            view: grant.allowed_permissions.view,
            input: request.view_only ? false : grant.allowed_permissions.input,
            tools: { ...grant.allowed_permissions.tools },
          },
        }
      : request;

  if (!isTauriRuntime()) {
    const descriptor: NativeSessionDescriptor = {
      session_id: grant?.session_id || generateLocalId("preview-session"),
      target_device_id: effectiveRequest.target_device_id,
      quality: effectiveRequest.quality,
      backend: "headless_prototype",
      view_only: effectiveRequest.view_only,
      virtual_display: effectiveRequest.virtual_display,
    };
    browserActiveSession = descriptor;
    return { ...descriptor };
  }

  const payload: Record<string, unknown> = { request: effectiveRequest };
  if (grant) {
    payload.session_grant = grant;
    payload.sessionGrant = grant;
    payload.grant_session_id = grant.session_id;
    payload.grant_token = grant.token;
  }
  if (assistId) {
    payload.assist_id = assistId;
    payload.assistId = assistId;
  }
  if (targetSpki) {
    payload.target_spki_sha256 = targetSpki;
    payload.targetSpkiSha256 = targetSpki;
  }
  return invokeTauriCommand<NativeSessionDescriptor>("start_remote_session", payload);
}

export async function stopRemoteSession(): Promise<void> {
  if (!isTauriRuntime()) {
    browserActiveSession = null;
    return;
  }
  await invokeTauriCommand<void>("stop_remote_session");
}

export async function sendWakeOnLan(deviceId: string): Promise<WakeDeviceResponse> {
  if (!isTauriRuntime()) {
    if (browserToken) {
      return browserFetchJson<WakeDeviceResponse>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/wake`,
        { method: "POST" }
      );
    }
    return {
      target_device_id: deviceId,
      relayed_agents: 0,
      message: `已向 ${deviceId} 广播局域网 WOL 魔术包（预览模式）`,
    };
  }
  return invokeTauriCommand<WakeDeviceResponse>("wake_device", { deviceId });
}

// ---------------------------------------------------------------------------
// Frozen v3 Typed IPC Bridges (Strict Tauri Runtime, Graceful Error Typing)
// ---------------------------------------------------------------------------

// 1. Remote PTY Terminal (`terminal*`)

export async function terminalOpen(request: TerminalOpenRequest): Promise<TerminalSessionInfo> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "terminal_open",
      "not_supported_in_preview",
      "纯浏览器预览模式无法创建远端 PTY 终端，请在桌面客户端中运行"
    );
  }
  return invokeTauriCommand<TerminalSessionInfo>(
    "terminal_open",
    { request },
    "远端终端服务尚未在当前客户端启用"
  );
}

export async function terminalWrite(terminalId: string, dataB64: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "terminal_write",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持写入远端终端"
    );
  }
  await invokeTauriCommand<void>(
    "terminal_write",
    { terminalId, dataB64 },
    "远端终端服务尚未在当前客户端启用"
  );
}

export async function terminalResize(
  terminalId: string,
  cols: number,
  rows: number
): Promise<void> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "terminal_resize",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持调整远端终端尺寸"
    );
  }
  await invokeTauriCommand<void>(
    "terminal_resize",
    { terminalId, cols, rows },
    "远端终端服务尚未在当前客户端启用"
  );
}

export async function terminalClose(terminalId: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "terminal_close",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持关闭远端终端"
    );
  }
  await invokeTauriCommand<void>(
    "terminal_close",
    { terminalId },
    "远端终端服务尚未在当前客户端启用"
  );
}

// 2. TCP Port Forwarding (`portForward*`)

export async function portForwardList(targetDeviceId: string): Promise<PortForwardRule[]> {
  if (!isTauriRuntime()) {
    return [...(browserPortRules[targetDeviceId] ?? [])];
  }
  return invokeTauriCommand<PortForwardRule[]>(
    "port_forward_list",
    { targetDeviceId },
    "端口映射服务尚未在当前客户端启用"
  );
}

export async function portForwardUpsert(
  targetDeviceId: string,
  rule: PortForwardRule
): Promise<PortForwardRule> {
  if (!isTauriRuntime()) {
    const existing = browserPortRules[targetDeviceId] ?? [];
    const normalized: PortForwardRule = {
      ...rule,
      local_bind: rule.local_bind || "127.0.0.1",
    };
    browserPortRules[targetDeviceId] = [
      ...existing.filter((item) => item.id !== normalized.id),
      normalized,
    ];
    return { ...normalized };
  }
  return invokeTauriCommand<PortForwardRule>(
    "port_forward_upsert",
    { targetDeviceId, rule },
    "端口映射服务尚未在当前客户端启用"
  );
}

export async function portForwardRemove(
  targetDeviceId: string,
  ruleId: string
): Promise<void> {
  if (!isTauriRuntime()) {
    const existing = browserPortRules[targetDeviceId] ?? [];
    browserPortRules[targetDeviceId] = existing.filter((item) => item.id !== ruleId);
    return;
  }
  await invokeTauriCommand<void>(
    "port_forward_remove",
    { targetDeviceId, ruleId },
    "端口映射服务尚未在当前客户端启用"
  );
}

// 3. Bidirectional Clipboard (`clipboard*`)

export async function clipboardGetState(
  targetDeviceId: string | null = null
): Promise<ClipboardStateSnapshot> {
  if (!isTauriRuntime()) {
    return {
      ...browserClipboardState,
      pending_files: [...browserClipboardState.pending_files],
    };
  }
  return invokeTauriCommand<ClipboardStateSnapshot>(
    "clipboard_get_state",
    { targetDeviceId },
    "剪贴板同步服务尚未在当前客户端启用"
  );
}

export async function clipboardSyncText(targetDeviceId: string, text: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserClipboardState = {
      ...browserClipboardState,
      last_seq: browserClipboardState.last_seq + 1,
    };
    return;
  }
  await invokeTauriCommand<void>(
    "clipboard_sync_text",
    { targetDeviceId, text },
    "剪贴板同步服务尚未在当前客户端启用"
  );
}

export async function clipboardOfferFiles(
  targetDeviceId: string,
  files: ClipboardFileDescriptor[]
): Promise<void> {
  if (!isTauriRuntime()) {
    browserClipboardState = {
      ...browserClipboardState,
      last_seq: browserClipboardState.last_seq + 1,
      pending_files: [...files],
    };
    return;
  }
  await invokeTauriCommand<void>(
    "clipboard_offer_files",
    { targetDeviceId, files },
    "剪贴板文件同步尚未在当前客户端启用"
  );
}

export async function clipboardRequestFiles(
  targetDeviceId: string,
  descriptorIds: string[],
  localDir: string
): Promise<TransferItem[]> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "clipboard_request_files",
      "not_supported_in_preview",
      "纯浏览器预览模式无法拉取剪贴板文件，请在桌面客户端中运行"
    );
  }
  return invokeTauriCommand<TransferItem[]>(
    "clipboard_request_files",
    { targetDeviceId, descriptorIds, localDir },
    "剪贴板文件同步尚未在当前客户端启用"
  );
}

// 4. Unified File Transfer (`fileTransfer*`)

export async function fileTransferListDir(
  targetDeviceId: string,
  remotePath: string
): Promise<RemoteDirEntry[]> {
  if (!isTauriRuntime()) {
    return [];
  }
  return invokeTauriCommand<RemoteDirEntry[]>(
    "file_transfer_list_dir",
    { targetDeviceId, remotePath },
    "远端文件浏览服务尚未在当前客户端启用"
  );
}

export async function fileTransferListQueue(
  targetDeviceId: string | null = null
): Promise<TransferItem[]> {
  if (!isTauriRuntime()) {
    return [...browserTransfers];
  }
  return invokeTauriCommand<TransferItem[]>(
    "file_transfer_list_queue",
    { targetDeviceId },
    "文件传输队列服务尚未在当前客户端启用"
  );
}

export async function fileTransferStart(
  targetDeviceId: string,
  request: TransferRequest
): Promise<TransferItem> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "file_transfer_start",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持真实文件传输，请在桌面客户端中运行"
    );
  }
  return invokeTauriCommand<TransferItem>(
    "file_transfer_start",
    { targetDeviceId, request },
    "文件传输服务尚未在当前客户端启用"
  );
}

export async function fileTransferPause(transferId: string): Promise<TransferItem> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "file_transfer_pause",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持暂停传输任务"
    );
  }
  return invokeTauriCommand<TransferItem>(
    "file_transfer_pause",
    { transferId },
    "文件传输服务尚未在当前客户端启用"
  );
}

export async function fileTransferResume(transferId: string): Promise<TransferItem> {
  if (!isTauriRuntime()) {
    throw new TauriBridgeError(
      "file_transfer_resume",
      "not_supported_in_preview",
      "纯浏览器预览模式不支持恢复传输任务"
    );
  }
  return invokeTauriCommand<TransferItem>(
    "file_transfer_resume",
    { transferId },
    "文件传输服务尚未在当前客户端启用"
  );
}

export async function fileTransferCancel(
  transferId: string,
  reason: string | null = null
): Promise<void> {
  if (!isTauriRuntime()) {
    browserTransfers = browserTransfers.filter((t) => t.transfer_id !== transferId);
    return;
  }
  await invokeTauriCommand<void>(
    "file_transfer_cancel",
    { transferId, reason },
    "文件传输服务尚未在当前客户端启用"
  );
}

// 5. Remote Assist (`assist*`)

export async function assistGetIdentity(): Promise<AssistDeviceIdentity> {
  if (!isTauriRuntime()) {
    return { ...browserAssistIdentity };
  }
  return invokeTauriCommand<AssistDeviceIdentity>(
    "assist_get_identity",
    undefined,
    "远程协助模块尚未在当前客户端启用"
  );
}

export async function assistSetConfig(
  allowAssist: boolean,
  codeMode: AssistCodeMode
): Promise<AssistDeviceIdentity> {
  if (!isTauriRuntime()) {
    browserAssistIdentity = {
      ...browserAssistIdentity,
      allow_assist: allowAssist,
      code_mode: codeMode,
    };
    return { ...browserAssistIdentity };
  }
  return invokeTauriCommand<AssistDeviceIdentity>(
    "assist_set_config",
    { allowAssist, codeMode },
    "远程协助模块尚未在当前客户端启用"
  );
}

export async function assistCreateTicket(
  allowedPermissions: SessionPermission = SESSION_PERMISSION_VIEW_ONLY,
  maxDurationSecs = 1800
): Promise<AssistCodeTicket> {
  if (!isTauriRuntime()) {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let tempCode = "";
    for (let i = 0; i < 6; i += 1) {
      tempCode += alphabet[Math.floor(Math.random() * alphabet.length)];
    }
    const ticket: AssistCodeTicket = {
      assist_id: generateLocalId("assist"),
      device_id: browserAssistIdentity.device_id,
      nine_digit_code: browserAssistIdentity.nine_digit_code,
      temp_code: tempCode,
      expires_at: new Date(Date.now() + maxDurationSecs * 1000).toISOString(),
      allowed_permissions: {
        view: allowedPermissions.view,
        input: allowedPermissions.input,
        tools: { ...allowedPermissions.tools },
      },
      max_duration_secs: maxDurationSecs,
    };
    browserAssistTicket = ticket;
    return { ...ticket };
  }
  return invokeTauriCommand<AssistCodeTicket>(
    "assist_create_ticket",
    { allowedPermissions, maxDurationSecs },
    "远程协助临时验证码服务尚未在当前客户端启用"
  );
}

export async function assistRedeem(
  request: AssistRedeemRequest
): Promise<AssistRedeemResponse> {
  if (!isTauriRuntime()) {
    const cleanNine = request.nine_digit_code.replace(/\D/g, "");
    const cleanTemp = request.temp_code.trim().toUpperCase();
    if (cleanNine.length !== 9) {
      throw new TauriBridgeError(
        "assist_redeem",
        "invoke_failed",
        "请输入有效的 9 位协助设备 ID"
      );
    }
    if (cleanTemp.length < 4) {
      throw new TauriBridgeError(
        "assist_redeem",
        "invoke_failed",
        "请输入有效的远程协助临时验证码"
      );
    }

    // Browser-preview fallback (C12): when controller_spki_sha256 is omitted/empty,
    // fill a dedicated deterministic preview controller SPKI distinct from any host SPKI.
    const controllerSpki =
      request.controller_spki_sha256.trim() || PREVIEW_CONTROLLER_SPKI_SHA256;

    if (browserToken) {
      const previewRequest: AssistRedeemRequest = {
        ...request,
        nine_digit_code: cleanNine,
        temp_code: cleanTemp,
        controller_spki_sha256: controllerSpki,
      };
      const response = await browserFetchJson<AssistRedeemResponse>("/api/v1/assist/redeem", {
        method: "POST",
        body: JSON.stringify(previewRequest),
      });
      rememberRedeemedAssist(response);
      return response;
    }

    const matchingTicket =
      browserAssistTicket && browserAssistTicket.nine_digit_code === cleanNine
        ? browserAssistTicket
        : null;
    if (matchingTicket && matchingTicket.temp_code.toUpperCase() !== cleanTemp) {
      throw new TauriBridgeError(
        "assist_redeem",
        "unauthorized",
        "临时验证码不正确，请核对后重试"
      );
    }

    const previewTarget = browserDevices.find((d) => !d.is_self) ?? DEMO_DEVICES[0];
    const targetDeviceId =
      matchingTicket?.device_id ?? previewTarget?.device_id ?? `assist-${cleanNine}`;
    const targetTrustedHost = browserTrustedHosts.find((h) => h.device_id === targetDeviceId);
    const targetSpki = matchingTicket
      ? browserAssistIdentity.spki_sha256 ?? DEFAULT_PREVIEW_HOST_STATUS.host_spki_sha256 ?? null
      : targetTrustedHost?.spki_sha256 ??
        previewTarget?.spki_sha256 ??
        "spki-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

    const allowedPermissions = matchingTicket
      ? {
          view: matchingTicket.allowed_permissions.view,
          input: matchingTicket.allowed_permissions.input,
          tools: { ...matchingTicket.allowed_permissions.tools },
        }
      : {
          view: SESSION_PERMISSION_VIEW_ONLY.view,
          input: SESSION_PERMISSION_VIEW_ONLY.input,
          tools: { ...SESSION_PERMISSION_VIEW_ONLY.tools },
        };

    const response: AssistRedeemResponse = {
      assist_id: matchingTicket?.assist_id ?? generateLocalId("preview-assist"),
      target_device_id: targetDeviceId,
      target_spki_sha256: targetSpki,
      grant: {
        session_id: generateLocalId("preview-assist-session"),
        target_device_id: targetDeviceId,
        token: generateLocalId("preview-assist-token"),
        expires_at:
          matchingTicket?.expires_at ?? new Date(Date.now() + 1800 * 1000).toISOString(),
        candidates: previewTarget?.candidates ? [...previewTarget.candidates] : [],
        controller_spki_sha256: controllerSpki,
        allowed_permissions: allowedPermissions,
        revoked: false,
      },
    };
    if (matchingTicket) {
      browserAssistTicket = null;
    }
    rememberRedeemedAssist(response);
    return response;
  }
  const response = await invokeTauriCommand<AssistRedeemResponse>(
    "assist_redeem",
    { request },
    "远程协助兑换服务尚未在当前客户端启用"
  );
  rememberRedeemedAssist(response);
  return response;
}

export async function assistRevokeTicket(assistId: string): Promise<void> {
  if (!isTauriRuntime()) {
    if (browserAssistTicket?.assist_id === assistId) {
      browserAssistTicket = null;
    }
    return;
  }
  await invokeTauriCommand<void>(
    "assist_revoke_ticket",
    { assistId },
    "远程协助撤销服务尚未在当前客户端启用"
  );
}

// 6. Partner Favorites (`favorite*`)

export async function favoriteList(): Promise<PartnerFavorite[]> {
  if (!isTauriRuntime()) {
    return [...browserFavorites];
  }
  return invokeTauriCommand<PartnerFavorite[]>(
    "favorite_list",
    undefined,
    "收藏伙伴服务尚未在当前客户端启用"
  );
}

export async function favoriteAdd(
  favorite: Omit<PartnerFavorite, "added_at"> & { added_at?: string }
): Promise<PartnerFavorite> {
  if (!isTauriRuntime()) {
    const entry: PartnerFavorite = {
      ...favorite,
      added_at: favorite.added_at ?? new Date().toISOString(),
    };
    browserFavorites = [
      entry,
      ...browserFavorites.filter((item) => item.device_id !== entry.device_id),
    ];
    return { ...entry };
  }
  return invokeTauriCommand<PartnerFavorite>(
    "favorite_add",
    { favorite },
    "收藏伙伴服务尚未在当前客户端启用"
  );
}

export async function favoriteRemove(deviceId: string): Promise<void> {
  if (!isTauriRuntime()) {
    browserFavorites = browserFavorites.filter((item) => item.device_id !== deviceId);
    return;
  }
  await invokeTauriCommand<void>(
    "favorite_remove",
    { deviceId },
    "收藏伙伴服务尚未在当前客户端启用"
  );
}

// 7. Device Remarks (`deviceRemark*`)

export async function deviceRemarkList(): Promise<Record<string, string>> {
  if (!isTauriRuntime()) {
    return { ...browserDeviceRemarks };
  }
  return invokeTauriCommand<Record<string, string>>(
    "device_remark_list",
    undefined,
    "设备备注服务尚未在当前客户端启用"
  );
}

export async function deviceRemarkSet(
  deviceId: string,
  request: DeviceRemarkRequest
): Promise<DeviceRemarkRecord> {
  if (!isTauriRuntime()) {
    const clean = request.remark.trim();
    browserDeviceRemarks[deviceId] = clean;
    return {
      device_id: deviceId,
      remark: clean,
      updated_at: new Date().toISOString(),
    };
  }
  return invokeTauriCommand<DeviceRemarkRecord>(
    "device_remark_set",
    { deviceId, request },
    "设备备注服务尚未在当前客户端启用"
  );
}

export async function deviceRemarkRemove(deviceId: string): Promise<void> {
  if (!isTauriRuntime()) {
    delete browserDeviceRemarks[deviceId];
    return;
  }
  await invokeTauriCommand<void>(
    "device_remark_remove",
    { deviceId },
    "设备备注服务尚未在当前客户端启用"
  );
}

// 8. Desktop Persistent Preferences (`desktopPrefs*`)

export async function desktopPrefsGet(): Promise<DesktopPreferences> {
  if (!isTauriRuntime()) {
    return {
      ...browserDesktopPrefs,
      controller_tool_permissions: { ...browserControllerToolConsent },
    };
  }
  return invokeTauriCommand<DesktopPreferences>(
    "desktop_prefs_get",
    undefined,
    "桌面偏好配置服务尚未在当前客户端启用"
  );
}

export async function desktopPrefsUpdate(
  patch: DesktopPrefsUpdatePatch
): Promise<DesktopPreferences> {
  if (!isTauriRuntime()) {
    const { controller_tool_consent: consentPatch, ...prefPatch } = patch;
    if (consentPatch) {
      const entries = Array.isArray(consentPatch) ? consentPatch : [consentPatch];
      for (const entry of entries) {
        const spkiKey = normalizeControllerSpki(entry.controller_spki_sha256);
        if (spkiKey) {
          browserControllerToolConsent[spkiKey] = normalizeToolPermission(entry.tools);
        }
      }
    }
    browserDesktopPrefs = { ...browserDesktopPrefs, ...prefPatch };
    return {
      ...browserDesktopPrefs,
      controller_tool_permissions: { ...browserControllerToolConsent },
    };
  }
  return invokeTauriCommand<DesktopPreferences>(
    "desktop_prefs_update",
    { patch },
    "桌面偏好配置服务尚未在当前客户端启用"
  );
}

// 9. Client Lock (`clientLock*`)

export async function clientLockStatus(): Promise<ClientLockStatus> {
  if (!isTauriRuntime()) {
    const status = { ...browserClientLockStatus };
    notifyClientLockStatusUpdated(status);
    return status;
  }
  const status = await invokeTauriCommand<ClientLockStatus>(
    "client_lock_status",
    undefined,
    "客户端锁定服务尚未在当前客户端启用"
  );
  notifyClientLockStatusUpdated(status);
  return status;
}

export async function clientLockSetPassword(password: string): Promise<ClientLockStatus> {
  if (!isTauriRuntime()) {
    browserPreviewLockToken = password;
    browserClientLockStatus = {
      enabled: true,
      locked: false,
      algorithm: "none",
      updated_at: new Date().toISOString(),
    };
    const status = { ...browserClientLockStatus };
    notifyClientLockStatusUpdated(status);
    return status;
  }
  const status = await invokeTauriCommand<ClientLockStatus>(
    "client_lock_set_password",
    { password },
    "客户端锁定服务尚未在当前客户端启用"
  );
  notifyClientLockStatusUpdated(status);
  return status;
}

export async function clientLockVerify(password: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    const matched = browserPreviewLockToken !== null && browserPreviewLockToken === password;
    if (matched) {
      browserClientLockStatus = { ...browserClientLockStatus, locked: false };
      notifyClientLockStatusUpdated({ ...browserClientLockStatus });
    }
    return matched;
  }
  return invokeTauriCommand<boolean>(
    "client_lock_verify",
    { password },
    "客户端锁定校验服务尚未在当前客户端启用"
  );
}

export async function clientLockClear(currentPassword: string): Promise<ClientLockStatus> {
  if (!isTauriRuntime()) {
    if (browserPreviewLockToken !== null && browserPreviewLockToken !== currentPassword) {
      throw new TauriBridgeError(
        "client_lock_clear",
        "unauthorized",
        "当前锁定密码不正确"
      );
    }
    browserPreviewLockToken = null;
    browserClientLockStatus = {
      enabled: false,
      locked: false,
      algorithm: "none",
      updated_at: new Date().toISOString(),
    };
    const status = { ...browserClientLockStatus };
    notifyClientLockStatusUpdated(status);
    return status;
  }
  const status = await invokeTauriCommand<ClientLockStatus>(
    "client_lock_clear",
    { currentPassword },
    "客户端锁定服务尚未在当前客户端启用"
  );
  notifyClientLockStatusUpdated(status);
  return status;
}

export async function clientLockNow(): Promise<ClientLockStatus> {
  if (!isTauriRuntime()) {
    if (!browserClientLockStatus.enabled) {
      throw new TauriBridgeError(
        "client_lock_now",
        "invoke_failed",
        "尚未设置客户端锁定密码"
      );
    }
    browserClientLockStatus = { ...browserClientLockStatus, locked: true };
    const status = { ...browserClientLockStatus };
    notifyClientLockStatusUpdated(status);
    return status;
  }
  const status = await invokeTauriCommand<ClientLockStatus>(
    "client_lock_now",
    undefined,
    "客户端锁定服务尚未在当前客户端启用"
  );
  notifyClientLockStatusUpdated(status);
  return status;
}

// ---------------------------------------------------------------------------
// Real-Time Engine Event Subscription (All 10 Events with Guaranteed Cleanup)
// ---------------------------------------------------------------------------

export interface EngineEventHandlers {
  onDevicesUpdated: (devices: DeviceInfo[]) => void;
  onHostStateUpdated: (host: LocalHostState) => void;
  onConnectionStateChanged: (state: ConnectionState) => void;
  onWolExecuted?: (payload: WolExecutedEvent) => void;
  onSessionStatus?: (payload: SessionStatusEvent) => void;
  onSessionEnded?: (payload: SessionEndedEvent) => void;
  onHostRuntimeStatus?: (status: HostRuntimeStatus) => void;
  onHostControlledState?: (snapshot: HostControlledSnapshot) => void;
  onHostNotice?: (message: string) => void;
  onLanPairIncoming?: (request: LanPairIncomingEvent) => void;
}

export async function subscribeEngineEvents(
  handlers: EngineEventHandlers
): Promise<() => void> {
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
    listen<WolExecutedEvent>("linkpulse://wol-executed", (event) => {
      handlers.onWolExecuted?.(event.payload);
    }),
    listen<SessionStatusEvent>("linkpulse://session-status", (event) => {
      handlers.onSessionStatus?.(event.payload);
    }),
    listen<SessionEndedEvent>("linkpulse://session-ended", (event) => {
      handlers.onSessionEnded?.(event.payload);
    }),
    listen<HostRuntimeStatus>("linkpulse://host-runtime-status", (event) => {
      handlers.onHostRuntimeStatus?.(event.payload);
    }),
    listen<HostControlledSnapshot>("linkpulse://host-controlled-state", (event) => {
      handlers.onHostControlledState?.(event.payload);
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

  let cleaned = false;
  const cleanupAll = () => {
    if (cleaned) return;
    cleaned = true;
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

export interface DesktopBridge {
  isTauriRuntime: typeof isTauriRuntime;
  fetchAuthState: typeof fetchAuthState;
  saveServerUrl: typeof saveServerUrl;
  loginAccount: typeof loginAccount;
  registerAccount: typeof registerAccount;
  logoutAccount: typeof logoutAccount;
  createQrLogin: typeof createQrLogin;
  pollQrLogin: typeof pollQrLogin;
  confirmQrLogin: typeof confirmQrLogin;
  fetchDevices: typeof fetchDevices;
  refreshDevices: typeof refreshDevices;
  fetchLocalHostState: typeof fetchLocalHostState;
  updateAllowRemote: typeof updateAllowRemote;
  fetchHostStatus: typeof fetchHostStatus;
  getHostControlledState?: typeof getHostControlledState;
  recheckHost: typeof recheckHost;
  listTrustedClients: typeof listTrustedClients;
  updateClientPermission: typeof updateClientPermission;
  revokeClient: typeof revokeClient;
  disconnectHostSession: typeof disconnectHostSession;
  sendHostSas: typeof sendHostSas;
  openPermissionSettings: typeof openPermissionSettings;
  getMacPermissionStatus?: typeof getMacPermissionStatus;
  requestMacPermissions?: typeof requestMacPermissions;
  relaunchApp?: typeof relaunchApp;
  fetchAuthPolicy: typeof fetchAuthPolicy;
  updateAuthPolicy: typeof updateAuthPolicy;
  listTrustedHosts: typeof listTrustedHosts;
  removeTrustedHost: typeof removeTrustedHost;
  createLanPairCode: typeof createLanPairCode;
  redeemLanPairCode: typeof redeemLanPairCode;
  respondLanPair: typeof respondLanPair;
  fetchQualityPreset: typeof fetchQualityPreset;
  updateQualityPreset: typeof updateQualityPreset;
  getActiveSession: typeof getActiveSession;
  startRemoteSession: typeof startRemoteSession;
  stopRemoteSession: typeof stopRemoteSession;
  sendWakeOnLan: typeof sendWakeOnLan;
  terminalOpen: typeof terminalOpen;
  terminalWrite: typeof terminalWrite;
  terminalResize: typeof terminalResize;
  terminalClose: typeof terminalClose;
  portForwardList: typeof portForwardList;
  portForwardUpsert: typeof portForwardUpsert;
  portForwardRemove: typeof portForwardRemove;
  clipboardGetState: typeof clipboardGetState;
  clipboardSyncText: typeof clipboardSyncText;
  clipboardOfferFiles: typeof clipboardOfferFiles;
  clipboardRequestFiles: typeof clipboardRequestFiles;
  fileTransferListDir: typeof fileTransferListDir;
  fileTransferListQueue: typeof fileTransferListQueue;
  fileTransferStart: typeof fileTransferStart;
  fileTransferPause: typeof fileTransferPause;
  fileTransferResume: typeof fileTransferResume;
  fileTransferCancel: typeof fileTransferCancel;
  assistGetIdentity: typeof assistGetIdentity;
  assistSetConfig: typeof assistSetConfig;
  assistCreateTicket: typeof assistCreateTicket;
  assistRedeem: typeof assistRedeem;
  assistRevokeTicket: typeof assistRevokeTicket;
  favoriteList: typeof favoriteList;
  favoriteAdd: typeof favoriteAdd;
  favoriteRemove: typeof favoriteRemove;
  deviceRemarkList: typeof deviceRemarkList;
  deviceRemarkSet: typeof deviceRemarkSet;
  deviceRemarkRemove: typeof deviceRemarkRemove;
  desktopPrefsGet: typeof desktopPrefsGet;
  desktopPrefsUpdate: typeof desktopPrefsUpdate;
  clientLockStatus: typeof clientLockStatus;
  clientLockSetPassword: typeof clientLockSetPassword;
  clientLockVerify: typeof clientLockVerify;
  clientLockClear: typeof clientLockClear;
  clientLockNow: typeof clientLockNow;
  subscribeEngineEvents: typeof subscribeEngineEvents;
}

export const tauriBridge: DesktopBridge = {
  isTauriRuntime,
  fetchAuthState,
  saveServerUrl,
  loginAccount,
  registerAccount,
  logoutAccount,
  createQrLogin,
  pollQrLogin,
  confirmQrLogin,
  fetchDevices,
  refreshDevices,
  fetchLocalHostState,
  updateAllowRemote,
  fetchHostStatus,
  getHostControlledState,
  recheckHost,
  listTrustedClients,
  updateClientPermission,
  revokeClient,
  disconnectHostSession,
  sendHostSas,
  openPermissionSettings,
  getMacPermissionStatus,
  requestMacPermissions,
  relaunchApp,
  fetchAuthPolicy,
  updateAuthPolicy,
  listTrustedHosts,
  removeTrustedHost,
  createLanPairCode,
  redeemLanPairCode,
  respondLanPair,
  fetchQualityPreset,
  updateQualityPreset,
  getActiveSession,
  startRemoteSession,
  stopRemoteSession,
  sendWakeOnLan,
  terminalOpen,
  terminalWrite,
  terminalResize,
  terminalClose,
  portForwardList,
  portForwardUpsert,
  portForwardRemove,
  clipboardGetState,
  clipboardSyncText,
  clipboardOfferFiles,
  clipboardRequestFiles,
  fileTransferListDir,
  fileTransferListQueue,
  fileTransferStart,
  fileTransferPause,
  fileTransferResume,
  fileTransferCancel,
  assistGetIdentity,
  assistSetConfig,
  assistCreateTicket,
  assistRedeem,
  assistRevokeTicket,
  favoriteList,
  favoriteAdd,
  favoriteRemove,
  deviceRemarkList,
  deviceRemarkSet,
  deviceRemarkRemove,
  desktopPrefsGet,
  desktopPrefsUpdate,
  clientLockStatus,
  clientLockSetPassword,
  clientLockVerify,
  clientLockClear,
  clientLockNow,
  subscribeEngineEvents,
};
