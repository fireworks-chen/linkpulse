import { useEffect, useSyncExternalStore } from "react";
import {
  callWithGracefulDegradation,
  clearLastRedeemedAssist,
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  getLastRedeemedAssist,
  isClientLockCorruptedError,
  isClientLockedError,
  normalizeControllerSpki,
  normalizeToolPermission,
  onClientLockRejected,
  onClientLockStatusUpdated,
  tauriBridge,
  type DesktopBridge,
  type EngineEventHandlers,
  type StartRemoteSessionOptions,
} from "../lib/tauriBridge";
import {
  DEFAULT_TOOL_CAPABILITIES,
  TOOL_PERMISSION_NONE,
  type AssistRedeemRequest,
  type AssistRedeemResponse,
  type AuthResponse,
  type AuthSessionState,
  type ClientLockStatus,
  type ConnectionState,
  type DesktopPreferences,
  type DeviceInfo,
  type DiagnosticNotice,
  type HostCapabilities,
  type HostControlledSnapshot,
  type HostRuntimeStatus,
  type LanPairDecision,
  type LanPairIncomingEvent,
  type LocalHostState,
  type NativeSessionDescriptor,
  type NoticeTone,
  type PartnerFavorite,
  type QualityPreset,
  type QrSessionConfirmResponse,
  type SessionEndedEvent,
  type SessionEventMeta,
  type SessionGrant,
  type SessionRequest,
  type SessionStatusEvent,
  type SessionStatusPhase,
  type ToolCapabilities,
  type ToolPermission,
  type WolExecutedEvent,
} from "../types";
import type {
  ActiveConnectionAttempt,
  CapabilitiesGateMap,
  DesktopStoreSnapshot,
  FeatureGate,
  SessionConnectionStage,
  SessionEventApplyResult,
  SessionEventDropReason,
  SessionGrantLike,
} from "./types";

const MAX_NOTICES = 20;
const MAX_TRACKED_KEYS = 512;
const DEFAULT_HOST_CONTROLLED: HostControlledSnapshot = {
  active_sessions: 0,
  controllers: [],
  started_at_ms: null,
};

function allowGate(): FeatureGate {
  return { enabled: true, reason: null };
}

function denyGate(reason: string): FeatureGate {
  return { enabled: false, reason };
}

function allDeniedGates(reason: string): CapabilitiesGateMap {
  const denied = denyGate(reason);
  return {
    remoteDesktop: denied,
    viewOnly: denied,
    virtualDisplay: denied,
    sendSas: denied,
    audio: denied,
    terminal: denied,
    portMapping: denied,
    fileTransfer: denied,
    fileUpload: denied,
    fileDownload: denied,
    dragDrop: denied,
    hostSendFloat: denied,
    clipboardRead: denied,
    clipboardWrite: denied,
    clipboardFiles: denied,
  };
}

export interface CapabilitiesGateOptions {
  nowMs?: number;
}

/**
 * Computes fail-closed `{ enabled, reason }` capability gates for every media and
 * host-tool action from live `HostCapabilities` intersected with `SessionGrant`.
 *
 * Unopened host capabilities and ungranted tools are explicitly disabled with a
 * clear Chinese explanation and NEVER simulated as enabled.
 */
export function capabilitiesGate(
  hostCaps: HostCapabilities | null | undefined,
  grant: SessionGrantLike | null | undefined,
  options?: CapabilitiesGateOptions
): CapabilitiesGateMap {
  if (!hostCaps) {
    return allDeniedGates("尚未获取目标主机能力信息");
  }

  if (grant?.revoked) {
    return allDeniedGates("当前会话授权已被撤销，请重新连接");
  }

  if (grant?.expires_at) {
    const expiresMs = Date.parse(grant.expires_at);
    const nowMs = options?.nowMs ?? Date.now();
    if (Number.isFinite(expiresMs) && expiresMs <= nowMs) {
      return allDeniedGates("当前会话授权已过期，请重新连接");
    }
  }

  const tools: ToolCapabilities = {
    ...DEFAULT_TOOL_CAPABILITIES,
    ...(hostCaps.tools ?? {}),
  };
  const perm = grant?.allowed_permissions ?? null;

  const hostSupportsStreaming =
    hostCaps.support_level === "full_host" || hostCaps.support_level === "view_only_host";
  const hostSupportsInput = hostCaps.support_level === "full_host";

  let viewOnly: FeatureGate;
  if (!hostSupportsStreaming) {
    viewOnly = denyGate("目标主机当前仅支持主控模式，未启用被控串流");
  } else if (perm && !perm.view) {
    viewOnly = denyGate("当前会话未授予画面观看权限");
  } else {
    viewOnly = allowGate();
  }

  let remoteDesktop: FeatureGate;
  if (!hostSupportsStreaming) {
    remoteDesktop = denyGate("目标主机当前仅支持主控模式，未启用被控串流");
  } else if (!hostSupportsInput) {
    remoteDesktop = denyGate("目标主机缺少系统输入控制权限，当前仅支持观看模式");
  } else if (perm && !perm.view) {
    remoteDesktop = denyGate("当前会话未授予画面观看权限");
  } else if (perm && !perm.input) {
    remoteDesktop = denyGate("当前会话仅授予观看权限，已锁定远程键鼠控制");
  } else {
    remoteDesktop = allowGate();
  }

  let virtualDisplay: FeatureGate;
  if (!viewOnly.enabled) {
    virtualDisplay = denyGate(viewOnly.reason ?? "当前会话不可用");
  } else if (
    hostCaps.virtual_display === "ready" ||
    hostCaps.virtual_display === "experimental_opt_in"
  ) {
    virtualDisplay = allowGate();
  } else if (hostCaps.virtual_display === "driver_missing") {
    virtualDisplay = denyGate("目标主机未安装或未就绪 SudoVDA 虚拟显示驱动");
  } else {
    virtualDisplay = denyGate("目标主机不支持独立虚拟显示器");
  }

  let audio: FeatureGate;
  if (!viewOnly.enabled) {
    audio = denyGate(viewOnly.reason ?? "当前会话不可用");
  } else if (
    hostCaps.audio_capture === "wasapi_loopback" ||
    hostCaps.audio_capture === "core_audio_process_tap"
  ) {
    audio = allowGate();
  } else if (hostCaps.audio_capture === "unavailable_muted") {
    audio = denyGate("目标主机系统音频采集受限，当前已静音保活");
  } else {
    audio = denyGate("目标主机未开启系统音频采集");
  }

  let sendSas: FeatureGate;
  if (!hostSupportsStreaming) {
    sendSas = denyGate("目标主机当前仅支持主控模式，不支持发送 Ctrl+Alt+Del");
  } else if (!hostCaps.supports_sas) {
    sendSas = denyGate("目标主机不支持发送安全注意序列 (Ctrl+Alt+Del)");
  } else if (!hostSupportsInput) {
    sendSas = denyGate("目标主机缺少系统输入控制权限，无法发送 Ctrl+Alt+Del");
  } else if (!perm) {
    sendSas = denyGate("请先建立已授权的可控会话后再发送 Ctrl+Alt+Del");
  } else if (!perm.view || !perm.input) {
    sendSas = denyGate("当前为仅观看模式，已禁用 Ctrl+Alt+Del");
  } else {
    sendSas = allowGate();
  }

  const gateTool = (
    hostCapEnabled: boolean,
    hostDisabledReason: string,
    grantPermEnabled: boolean,
    noGrantReason: string,
    permDeniedReason: string
  ): FeatureGate => {
    if (!tools.bus_tls_h2) {
      return denyGate("目标主机未启用 :48191 安全工具总线，无法使用该工具");
    }
    if (!hostCapEnabled) {
      return denyGate(hostDisabledReason);
    }
    if (!perm) {
      return denyGate(noGrantReason);
    }
    if (!grantPermEnabled) {
      return denyGate(permDeniedReason);
    }
    return allowGate();
  };

  const terminal = gateTool(
    tools.terminal,
    "目标主机未开放远端终端功能",
    Boolean(perm?.tools.terminal),
    "当前尚未获得远端终端会话授权",
    "当前会话未授予远端终端权限，请在被控端授权后再使用"
  );

  const portMapping = gateTool(
    tools.port_mapping,
    "目标主机未开放端口映射功能",
    Boolean(perm?.tools.port_mapping),
    "当前尚未获得端口映射会话授权",
    "当前会话未授予端口映射权限，请在被控端授权后再使用"
  );

  const fileUpload = gateTool(
    tools.file_transfer,
    "目标主机未开放文件传输功能",
    Boolean(perm?.tools.file_upload),
    "当前尚未获得文件传输会话授权",
    "当前会话未授予文件上传权限，请在被控端授权后再使用"
  );

  const fileDownload = gateTool(
    tools.file_transfer,
    "目标主机未开放文件传输功能",
    Boolean(perm?.tools.file_download),
    "当前尚未获得文件传输会话授权",
    "当前会话未授予文件下载权限，请在被控端授权后再使用"
  );

  let fileTransfer: FeatureGate;
  if (fileUpload.enabled || fileDownload.enabled) {
    fileTransfer = allowGate();
  } else if (!tools.bus_tls_h2) {
    fileTransfer = denyGate("目标主机未启用 :48191 安全工具总线，无法使用文件传输");
  } else if (!tools.file_transfer) {
    fileTransfer = denyGate("目标主机未开放文件传输功能");
  } else if (!perm) {
    fileTransfer = denyGate("当前尚未获得文件传输会话授权");
  } else {
    fileTransfer = denyGate("当前会话未授予文件上传或下载权限，请在被控端授权后再使用");
  }

  const dragDrop = gateTool(
    tools.file_transfer && tools.drag_drop,
    !tools.file_transfer
      ? "目标主机未开放文件传输功能"
      : "目标主机未启用拖放上传功能",
    Boolean(perm?.tools.file_upload),
    "当前尚未获得文件上传会话授权",
    "当前会话未授予文件上传权限，已禁用拖放上传"
  );

  const hostSendFloat = gateTool(
    tools.file_transfer && tools.host_send_float,
    !tools.file_transfer
      ? "目标主机未开放文件传输功能"
      : "目标主机未启用被控端发送浮窗",
    Boolean(perm?.tools.file_download),
    "当前尚未获得文件下载会话授权",
    "当前会话未授予文件下载权限，已禁用被控端发送浮窗"
  );

  const clipboardRead = gateTool(
    tools.clipboard_text,
    "目标主机未开放剪贴板同步功能",
    Boolean(perm?.tools.clipboard_read),
    "当前尚未获得剪贴板同步会话授权",
    "当前会话未授予剪贴板读取权限"
  );

  const clipboardWrite = gateTool(
    tools.clipboard_text,
    "目标主机未开放剪贴板同步功能",
    Boolean(perm?.tools.clipboard_write),
    "当前尚未获得剪贴板同步会话授权",
    "当前会话未授予剪贴板写入权限"
  );

  let clipboardFiles: FeatureGate;
  if (!tools.bus_tls_h2) {
    clipboardFiles = denyGate("目标主机未启用 :48191 安全工具总线，无法使用剪贴板文件互传");
  } else if (!tools.clipboard_files) {
    clipboardFiles = denyGate("目标主机未开放剪贴板文件互传功能");
  } else if (!perm) {
    clipboardFiles = denyGate("当前尚未获得剪贴板文件同步会话授权");
  } else if (!perm.tools.clipboard_read && !perm.tools.clipboard_write) {
    clipboardFiles = denyGate("当前会话未授予剪贴板同步权限");
  } else if (!perm.tools.file_upload && !perm.tools.file_download) {
    clipboardFiles = denyGate("当前会话未授予文件传输权限，无法通过剪贴板互传文件");
  } else {
    clipboardFiles = allowGate();
  }

  return {
    remoteDesktop,
    viewOnly,
    virtualDisplay,
    sendSas,
    audio,
    terminal,
    portMapping,
    fileTransfer,
    fileUpload,
    fileDownload,
    dragDrop,
    hostSendFloat,
    clipboardRead,
    clipboardWrite,
    clipboardFiles,
  };
}

export interface ExtractedSessionEventMeta {
  attemptId: string | null;
  sessionId: string | null;
  seq: number | null;
}

function cleanOptionalId(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeSeq(raw: number | undefined): number | null {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) {
    return null;
  }
  return Math.floor(raw);
}

/**
 * Extracts correlation metadata from either top-level flattened fields or nested `meta`.
 */
export function extractSessionEventMeta(payload: {
  session_id?: string | null;
  attempt_id?: string | null;
  seq?: number;
  meta?: SessionEventMeta | null;
}): ExtractedSessionEventMeta {
  const attemptId =
    cleanOptionalId(payload.attempt_id) ?? cleanOptionalId(payload.meta?.attempt_id);
  const sessionId =
    cleanOptionalId(payload.session_id) ?? cleanOptionalId(payload.meta?.session_id);
  const seq = normalizeSeq(payload.seq) ?? normalizeSeq(payload.meta?.seq);
  return { attemptId, sessionId, seq };
}

function mapPhaseToStage(
  phase: SessionStatusPhase,
  prevStage: SessionConnectionStage,
  alreadyPresented: boolean
): SessionConnectionStage {
  switch (phase) {
    case "first_frame_presented":
      return "presented";
    case "connecting":
      return alreadyPresented ? prevStage : "connecting";
    case "pairing":
      return alreadyPresented ? prevStage : "pairing";
    case "launching":
      return alreadyPresented ? prevStage : "launching";
    case "streaming":
      return alreadyPresented ? "presented" : "streaming";
    case "recovering":
    case "decode_stall":
    case "engine_restarting":
    case "connection_timeout":
      return "recovering";
    case "network_okay":
      return alreadyPresented ? "presented" : prevStage === "recovering" ? "streaming" : prevStage;
    default:
      return prevStage;
  }
}

function isRecoveryWarningPhase(phase: SessionStatusPhase): boolean {
  return (
    phase === "recovering" ||
    phase === "network_poor" ||
    phase === "decode_stall" ||
    phase === "engine_restarting" ||
    phase === "connection_timeout"
  );
}

function addBounded(set: Set<string>, value: string, limit = MAX_TRACKED_KEYS): void {
  if (set.has(value)) return;
  if (set.size >= limit) {
    const oldest = set.values().next().value;
    if (oldest !== undefined) {
      set.delete(oldest);
    }
  }
  set.add(value);
}

function setBounded(
  map: Map<string, number>,
  key: string,
  value: number,
  limit = MAX_TRACKED_KEYS
): void {
  if (!map.has(key) && map.size >= limit) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      map.delete(oldest);
    }
  }
  map.set(key, value);
}

function formatErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "操作失败，请稍后重试";
}

/**
 * Derives a stable account-scope key from `AuthSessionState` (C15).
 * Returns `null` when unauthenticated (`local_offline` scope), or
 * `<normalized_server_url>::<user_id_or_account>` when authenticated.
 */
export function deriveAccountIdentityKey(
  auth: AuthSessionState | null | undefined
): string | null {
  if (!auth?.authenticated || !auth.user) {
    return null;
  }
  const userId = cleanOptionalId(auth.user.user_id) ?? cleanOptionalId(auth.user.account);
  if (!userId) {
    return null;
  }
  const serverUrl = auth.server_url?.trim().replace(/\/+$/, "") ?? "";
  return serverUrl ? `${serverUrl}::${userId}` : userId;
}

export interface RedeemedAssistState {
  assist_id: string;
  target_device_id: string;
  target_spki_sha256: string | null;
  grant: SessionGrant;
  redeemed_at: string;
}

export interface DesktopStoreState extends DesktopStoreSnapshot {
  redeemedAssist: RedeemedAssistState | null;
  controllerToolConsent: Record<string, ToolPermission>;
}

export interface DesktopStoreDeps {
  bridge?: DesktopBridge;
  now?: () => Date;
  generateId?: () => string;
}

export interface StartConnectionOptions {
  grant?: SessionGrant | null;
  assistId?: string | null;
  targetSpkiSha256?: string | null;
  attemptId?: string;
}

export interface ConnectViaAssistOptions {
  quality?: QualityPreset;
  virtualDisplay?: boolean;
  clientWidth?: number;
  clientHeight?: number;
  clientFps?: number;
  attemptId?: string;
}

export interface DesktopStore {
  getSnapshot: () => DesktopStoreState;
  getServerSnapshot: () => DesktopStoreState;
  subscribe: (listener: () => void) => () => void;
  start: () => Promise<() => void>;
  hydrate: () => Promise<void>;
  dispose: () => void;
  getAccountGeneration: () => number;
  setAuthState: (auth: AuthSessionState) => boolean;
  syncAuthState: () => Promise<AuthSessionState>;
  loginAccount: (account: string, password: string) => Promise<AuthResponse>;
  registerAccount: (
    account: string,
    password: string,
    displayName?: string
  ) => Promise<AuthResponse>;
  logoutAccount: () => Promise<void>;
  startConnection: (
    request: SessionRequest,
    options?: StartConnectionOptions
  ) => Promise<NativeSessionDescriptor | null>;
  cancelConnection: () => Promise<void>;
  stopSession: () => Promise<void>;
  bindAttempt: (attemptId: string, sessionId?: string | null) => void;
  setActiveGrant: (grant: SessionGrant | null) => void;
  setRedeemedAssist: (response: AssistRedeemResponse | null) => void;
  redeemAssistCode: (request: AssistRedeemRequest) => Promise<AssistRedeemResponse>;
  connectViaAssistCode: (
    request: AssistRedeemRequest,
    options?: ConnectViaAssistOptions
  ) => Promise<{ redeem: AssistRedeemResponse; session: NativeSessionDescriptor | null }>;
  reportClientLockRejection: (err: unknown) => void;
  setClientLockStatus: (status: ClientLockStatus | null) => void;
  handleSessionStatus: (payload: SessionStatusEvent) => SessionEventApplyResult;
  handleSessionEnded: (payload: SessionEndedEvent) => SessionEventApplyResult;
  respondToIncomingLanPair: (
    requestId: string,
    decision: LanPairDecision,
    toolPermission?: ToolPermission | null
  ) => Promise<void>;
  updateControllerToolConsent: (
    controllerSpkiSha256: string,
    tools: ToolPermission
  ) => Promise<DesktopPreferences>;
  setControllerToolConsentLocal: (
    controllerSpkiSha256: string,
    tools: ToolPermission | null
  ) => void;
  setAllowRemote: (allow: boolean) => Promise<LocalHostState>;
  refreshDevices: () => Promise<DeviceInfo[]>;
  refreshPartnerFavorites: () => Promise<PartnerFavorite[]>;
  refreshDeviceRemarks: () => Promise<Record<string, string>>;
  sendHostSas: () => Promise<void>;
  confirmQrLogin: (qrId: string) => Promise<QrSessionConfirmResponse>;
  dismissNotice: (id: number) => void;
  getCapabilitiesGate: (
    hostCaps?: HostCapabilities | null,
    grant?: SessionGrantLike | null,
    options?: CapabilitiesGateOptions
  ) => CapabilitiesGateMap;
}

function createInitialSnapshot(runtime: "tauri" | "browser_preview"): DesktopStoreState {
  return {
    runtime,
    hydrated: false,
    loading: false,
    auth: {
      authenticated: false,
      server_url: DEFAULT_SERVER_URL,
      user: null,
      connection_state: "disconnected",
    },
    authPolicy: "same_account_preferred",
    qualityPreset: "original",
    devices: [],
    localHost: { ...DEFAULT_LOCAL_HOST },
    hostRuntimeStatus: null,
    hostControlled: { ...DEFAULT_HOST_CONTROLLED },
    hostControlledAuthoritative: false,
    trustedHosts: [],
    trustedClients: [],
    activeSession: null,
    activeGrant: null,
    redeemedAssist: null,
    controllerToolConsent: {},
    connection: null,
    incomingLanPair: null,
    lastWolEvent: null,
    notices: [],
    favorites: [],
    deviceRemarks: {},
    assistIdentity: null,
    assistTicket: null,
    desktopPrefs: null,
    clientLock: null,
    portForwardRules: {},
    transfers: [],
    unavailableCommands: [],
    lastError: null,
  };
}

function normalizeControllerToolConsentMap(
  raw: Record<string, ToolPermission> | null | undefined
): Record<string, ToolPermission> | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const normalized: Record<string, ToolPermission> = {};
  for (const [spki, tools] of Object.entries(raw)) {
    const key = normalizeControllerSpki(spki);
    if (key) {
      normalized[key] = normalizeToolPermission(tools);
    }
  }
  return normalized;
}

function normalizeClientLockStatus(
  status: ClientLockStatus | null
): ClientLockStatus | null {
  if (!status) return null;
  if (status.corrupted) {
    return {
      ...status,
      enabled: true,
      locked: true,
      corrupted: true,
    };
  }
  return status;
}

function isGrantUsable(grant: SessionGrant | null | undefined, nowMs: number): grant is SessionGrant {
  if (!grant || grant.revoked) return false;
  if (grant.expires_at) {
    const exp = Date.parse(grant.expires_at);
    if (Number.isFinite(exp) && exp <= nowMs) {
      return false;
    }
  }
  return true;
}

export function createDesktopStore(deps: DesktopStoreDeps = {}): DesktopStore {
  const bridge: DesktopBridge = deps.bridge ?? tauriBridge;
  const now = deps.now ?? (() => new Date());
  let localAttemptCounter = 0;
  const generateId =
    deps.generateId ??
    (() => {
      localAttemptCounter += 1;
      if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
        return crypto.randomUUID();
      }
      return `attempt-${localAttemptCounter}-${now().getTime()}`;
    });

  const initialRuntime = bridge.isTauriRuntime() ? "tauri" : "browser_preview";
  let snapshot: DesktopStoreState = createInitialSnapshot(initialRuntime);

  const listeners = new Set<() => void>();
  let noticeSeq = 0;

  // Event subscription lifecycle state
  let disposed = false;
  let subscribeEpoch = 0;
  let unlistenEngine: (() => void) | null = null;
  let unlistenLockRejections: (() => void) | null = null;
  let unlistenLockStatus: (() => void) | null = null;

  // Connection cancellation / re-entrancy protection
  let connectEpoch = 0;
  let activeConnectEpoch: number | null = null;

  // Account identity isolation & stale-response rejection state (C15)
  let accountGeneration = 0;
  let activeAccountId: string | null = deriveAccountIdentityKey(snapshot.auth);
  let hydrateEpoch = 0;
  let authSyncEpoch = 0;
  let authActionEpoch = 0;
  let devicesFetchEpoch = 0;
  let favoritesFetchEpoch = 0;
  let remarksFetchEpoch = 0;
  let hostControlledEventEpoch = 0;
  let hostRuntimeStatusEventEpoch = 0;
  let localHostEventEpoch = 0;

  // Session event sequencing & deduplication state
  let activeBackendAttemptId: string | null = null;
  let activeSessionId: string | null = null;
  const retiredAttemptIds = new Set<string>();
  const retiredSessionIds = new Set<string>();
  const cancelledUnboundTargets = new Set<string>();
  const lastSeqByAttempt = new Map<string, number>();
  const lastSeqBySession = new Map<string, number>();
  const seenEventKeys = new Set<string>();

  const emitChange = () => {
    for (const listener of listeners) {
      listener();
    }
  };

  const setState = (updater: (prev: DesktopStoreState) => DesktopStoreState) => {
    const next = updater(snapshot);
    if (Object.is(next, snapshot)) return;
    snapshot = next;
    emitChange();
  };

  const setClientLockStatus = (status: ClientLockStatus | null): void => {
    const normalized = normalizeClientLockStatus(status);
    setState((prev) => ({
      ...prev,
      clientLock: normalized,
      lastError:
        normalized && !normalized.locked && !normalized.corrupted && prev.lastError && isClientLockedError(prev.lastError)
          ? null
          : prev.lastError,
    }));
  };

  const reportClientLockRejection = (err: unknown): void => {
    if (!isClientLockedError(err)) return;
    const corrupted = isClientLockCorruptedError(err);
    const message = formatErrorMessage(err);
    setState((prev) => ({
      ...prev,
      lastError: message,
      clientLock: {
        enabled: true,
        locked: true,
        corrupted: corrupted || Boolean(prev.clientLock?.corrupted),
        algorithm: prev.clientLock?.algorithm === "argon2id" ? "argon2id" : "argon2id",
        updated_at: prev.clientLock?.updated_at ?? null,
      },
      notices: appendNotice(
        prev.notices,
        "error",
        corrupted ? "本地客户端锁定文件损坏" : "客户端已锁定",
        message
      ),
    }));
  };

  const appendNotice = (
    notices: DiagnosticNotice[],
    tone: NoticeTone,
    title: string,
    message: string
  ): DiagnosticNotice[] => {
    noticeSeq += 1;
    const item: DiagnosticNotice = {
      id: noticeSeq,
      tone,
      title,
      message,
      timestamp: now().toISOString(),
    };
    return [item, ...notices].slice(0, MAX_NOTICES);
  };

  const retireCurrentTracking = (targetToGuardIfUnbound: string | null) => {
    if (activeBackendAttemptId) {
      addBounded(retiredAttemptIds, activeBackendAttemptId);
    } else if (targetToGuardIfUnbound) {
      addBounded(cancelledUnboundTargets, targetToGuardIfUnbound);
    }
    if (activeSessionId) {
      addBounded(retiredSessionIds, activeSessionId);
    }
    if (snapshot.activeSession?.session_id) {
      addBounded(retiredSessionIds, snapshot.activeSession.session_id);
    }
    activeBackendAttemptId = null;
    activeSessionId = null;
  };

  const evaluateAndCommitEvent = (
    kind: "status" | "ended",
    payload: SessionStatusEvent | SessionEndedEvent
  ): { accepted: true; meta: ExtractedSessionEventMeta } | { accepted: false; reason: SessionEventDropReason } => {
    const meta = extractSessionEventMeta(payload);
    const { attemptId, sessionId, seq } = meta;

    if (attemptId && retiredAttemptIds.has(attemptId)) {
      return { accepted: false, reason: "stale_attempt" };
    }
    if (sessionId && retiredSessionIds.has(sessionId)) {
      return { accepted: false, reason: "stale_session" };
    }
    if (sessionId && activeSessionId !== null && sessionId !== activeSessionId) {
      return { accepted: false, reason: "mismatched_session" };
    }

    if (attemptId) {
      if (activeBackendAttemptId !== null && attemptId !== activeBackendAttemptId) {
        return { accepted: false, reason: "mismatched_attempt" };
      }
      if (activeBackendAttemptId === null) {
        if (snapshot.connection !== null) {
          if (
            payload.target_device_id &&
            snapshot.connection.targetDeviceId &&
            payload.target_device_id !== snapshot.connection.targetDeviceId
          ) {
            return { accepted: false, reason: "mismatched_attempt" };
          }
        } else {
          if (
            payload.target_device_id &&
            cancelledUnboundTargets.has(payload.target_device_id)
          ) {
            addBounded(retiredAttemptIds, attemptId);
            if (sessionId) addBounded(retiredSessionIds, sessionId);
            return { accepted: false, reason: "stale_attempt" };
          }
          if (
            kind === "ended" &&
            (snapshot.activeSession === null ||
              (sessionId !== null && snapshot.activeSession.session_id !== sessionId))
          ) {
            return { accepted: false, reason: "no_active_session" };
          }
        }
      }
    } else if (sessionId) {
      if (activeSessionId !== null && sessionId !== activeSessionId) {
        return { accepted: false, reason: "mismatched_session" };
      }
      if (activeSessionId === null) {
        if (
          payload.target_device_id &&
          cancelledUnboundTargets.has(payload.target_device_id)
        ) {
          addBounded(retiredSessionIds, sessionId);
          return { accepted: false, reason: "stale_session" };
        }
        if (kind === "ended" && snapshot.connection === null && snapshot.activeSession === null) {
          return { accepted: false, reason: "no_active_session" };
        }
      }
    } else if (kind === "ended" && snapshot.connection === null && snapshot.activeSession === null) {
      return { accepted: false, reason: "no_active_session" };
    }

    const prevAttemptSeq = attemptId ? (lastSeqByAttempt.get(attemptId) ?? 0) : 0;
    const prevSessionSeq = sessionId ? (lastSeqBySession.get(sessionId) ?? 0) : 0;
    const prevSeq = Math.max(prevAttemptSeq, prevSessionSeq);

    if (seq !== null) {
      const dedupeKey = `${kind}|${attemptId ?? ""}|${sessionId ?? ""}|${seq}`;
      if (seenEventKeys.has(dedupeKey) || seq === prevSeq) {
        return { accepted: false, reason: "duplicate_seq" };
      }
      if (seq < prevSeq) {
        return { accepted: false, reason: "out_of_order_seq" };
      }
      addBounded(seenEventKeys, dedupeKey);
    } else if (prevSeq > 0) {
      return { accepted: false, reason: "unsequenced_after_sequenced" };
    }

    // Commit correlation & monotonic watermark.
    if (attemptId) {
      activeBackendAttemptId = attemptId;
      if (seq !== null) {
        setBounded(lastSeqByAttempt, attemptId, seq);
      }
    }
    if (sessionId) {
      activeSessionId = sessionId;
      if (seq !== null) {
        setBounded(lastSeqBySession, sessionId, seq);
      }
    }

    if (kind === "ended") {
      if (attemptId) addBounded(retiredAttemptIds, attemptId);
      if (activeBackendAttemptId) addBounded(retiredAttemptIds, activeBackendAttemptId);
      if (sessionId) addBounded(retiredSessionIds, sessionId);
      if (activeSessionId) addBounded(retiredSessionIds, activeSessionId);
      activeBackendAttemptId = null;
      activeSessionId = null;
    }

    return { accepted: true, meta };
  };

  const handleSessionStatus = (payload: SessionStatusEvent): SessionEventApplyResult => {
    const decision = evaluateAndCommitEvent("status", payload);
    if (!decision.accepted) {
      return decision;
    }

    const { attemptId, sessionId, seq } = decision.meta;
    const timestamp = now().toISOString();

    setState((prev) => {
      const existing = prev.connection;
      const alreadyPresented =
        Boolean(existing?.firstFramePresented) || payload.phase === "first_frame_presented";
      const nextStage = mapPhaseToStage(
        payload.phase,
        existing?.stage ?? "connecting",
        alreadyPresented
      );
      const nextOverlayVisible = alreadyPresented
        ? false
        : existing
          ? existing.overlayVisible
          : true;

      const nextConnection: ActiveConnectionAttempt = {
        attemptId: existing?.attemptId ?? attemptId ?? generateId(),
        backendAttemptId: attemptId ?? existing?.backendAttemptId ?? null,
        targetDeviceId: payload.target_device_id || existing?.targetDeviceId || "",
        viewOnly: existing?.viewOnly ?? prev.activeSession?.view_only ?? false,
        virtualDisplay:
          existing?.virtualDisplay ?? prev.activeSession?.virtual_display ?? false,
        sessionId: sessionId ?? existing?.sessionId ?? prev.activeSession?.session_id ?? null,
        stage: nextStage,
        message: payload.message || existing?.message || "",
        lastSeq: seq ?? existing?.lastSeq ?? 0,
        firstFramePresented: alreadyPresented,
        overlayVisible: nextOverlayVisible,
        error: null,
        startedAt: existing?.startedAt ?? timestamp,
        updatedAt: timestamp,
      };

      let nextActiveSession = prev.activeSession;
      if (nextActiveSession && payload.phase === "view_only") {
        if (payload.message.includes("仅观看")) {
          nextActiveSession = { ...nextActiveSession, view_only: true };
        } else if (payload.message.includes("完整控制")) {
          nextActiveSession = { ...nextActiveSession, view_only: false };
        }
      } else if (
        nextActiveSession &&
        (payload.phase === "virtual_display_on" || payload.phase === "virtual_display_off")
      ) {
        nextActiveSession = {
          ...nextActiveSession,
          virtual_display: payload.phase === "virtual_display_on",
        };
      }

      let nextNotices = prev.notices;
      if (isRecoveryWarningPhase(payload.phase)) {
        nextNotices = appendNotice(
          nextNotices,
          "warning",
          "连接恢复提示",
          payload.message || "远端连接波动，正在尝试恢复画面"
        );
      } else if (payload.phase === "network_okay" || payload.phase === "notice") {
        nextNotices = appendNotice(nextNotices, "info", "会话提示", payload.message);
      }

      return {
        ...prev,
        activeSession: nextActiveSession,
        connection: nextConnection,
        notices: nextNotices,
      };
    });

    return { accepted: true };
  };

  const handleSessionEnded = (payload: SessionEndedEvent): SessionEventApplyResult => {
    const decision = evaluateAndCommitEvent("ended", payload);
    if (!decision.accepted) {
      return decision;
    }

    const { attemptId, sessionId, seq } = decision.meta;
    const timestamp = now().toISOString();
    activeConnectEpoch = null;

    setState((prev) => {
      const matchesActive =
        !prev.activeSession ||
        !sessionId ||
        prev.activeSession.session_id === sessionId;
      const nextConnection: ActiveConnectionAttempt | null = prev.connection
        ? {
            ...prev.connection,
            backendAttemptId: attemptId ?? prev.connection.backendAttemptId,
            sessionId: sessionId ?? prev.connection.sessionId,
            stage: "ended",
            message: payload.reason || "远程会话已结束",
            lastSeq: seq ?? prev.connection.lastSeq,
            overlayVisible: false,
            updatedAt: timestamp,
          }
        : null;

      const isAbnormal =
        Boolean(payload.reason) &&
        !payload.reason.includes("已断开") &&
        !payload.reason.includes("已结束");

      const matchesRedeemedAssist =
        Boolean(prev.redeemedAssist) &&
        (!sessionId || prev.redeemedAssist?.grant.session_id === sessionId);
      if (matchesRedeemedAssist && prev.redeemedAssist) {
        clearLastRedeemedAssist(prev.redeemedAssist.grant.session_id);
      }

      return {
        ...prev,
        activeSession: matchesActive ? null : prev.activeSession,
        activeGrant: matchesActive ? null : prev.activeGrant,
        redeemedAssist: matchesRedeemedAssist ? null : prev.redeemedAssist,
        connection: nextConnection,
        notices: payload.reason
          ? appendNotice(
              prev.notices,
              isAbnormal ? "warning" : "info",
              "远程会话结束",
              payload.reason
            )
          : prev.notices,
      };
    });

    return { accepted: true };
  };

  const eventHandlers: EngineEventHandlers = {
    onDevicesUpdated: (devices: DeviceInfo[]) => {
      setState((prev) => ({ ...prev, devices }));
    },
    onHostStateUpdated: (localHost: LocalHostState) => {
      localHostEventEpoch += 1;
      setState((prev) => ({ ...prev, localHost }));
    },
    onConnectionStateChanged: (connectionState: ConnectionState) => {
      setState((prev) => ({
        ...prev,
        auth: { ...prev.auth, connection_state: connectionState },
      }));
    },
    onWolExecuted: (wol: WolExecutedEvent) => {
      setState((prev) => ({
        ...prev,
        lastWolEvent: wol,
        notices: appendNotice(
          prev.notices,
          "info",
          "远程唤醒已发送",
          `已向 ${wol.target_device_id} (${wol.mac_address}) 发送局域网唤醒包`
        ),
      }));
    },
    onSessionStatus: (payload: SessionStatusEvent) => {
      handleSessionStatus(payload);
    },
    onSessionEnded: (payload: SessionEndedEvent) => {
      handleSessionEnded(payload);
    },
    onHostRuntimeStatus: (hostRuntimeStatus: HostRuntimeStatus) => {
      hostRuntimeStatusEventEpoch += 1;
      setState((prev) => ({ ...prev, hostRuntimeStatus }));
    },
    onHostControlledState: (hostControlled: HostControlledSnapshot) => {
      hostControlledEventEpoch += 1;
      const normalized: HostControlledSnapshot = hostControlled
        ? {
            active_sessions: Math.max(0, hostControlled.active_sessions ?? 0),
            controllers: Array.isArray(hostControlled.controllers)
              ? hostControlled.controllers
              : [],
            started_at_ms:
              (hostControlled.active_sessions ?? 0) > 0
                ? hostControlled.started_at_ms ?? null
                : null,
          }
        : { ...DEFAULT_HOST_CONTROLLED };
      setState((prev) => {
        const isZero = normalized.active_sessions === 0;
        const nextLocalHost =
          prev.localHost.active_sessions !== normalized.active_sessions
            ? { ...prev.localHost, active_sessions: normalized.active_sessions }
            : prev.localHost;
        const nextHostRuntimeStatus =
          prev.hostRuntimeStatus &&
          prev.hostRuntimeStatus.active_sessions !== normalized.active_sessions
            ? { ...prev.hostRuntimeStatus, active_sessions: normalized.active_sessions }
            : prev.hostRuntimeStatus;
        const nextTrustedClients =
          isZero && prev.trustedClients.some((c) => c.connected)
            ? prev.trustedClients.map((c) => (c.connected ? { ...c, connected: false } : c))
            : prev.trustedClients;
        return {
          ...prev,
          hostControlled: normalized,
          hostControlledAuthoritative: true,
          localHost: nextLocalHost,
          hostRuntimeStatus: nextHostRuntimeStatus,
          trustedClients: nextTrustedClients,
        };
      });
    },
    onHostNotice: (message: string) => {
      setState((prev) => ({
        ...prev,
        notices: appendNotice(prev.notices, "info", "本机被控通知", message),
      }));
    },
    onLanPairIncoming: (incomingLanPair: LanPairIncomingEvent) => {
      setState((prev) => ({ ...prev, incomingLanPair }));
    },
  };

  const releaseEngineListeners = () => {
    const fn = unlistenEngine;
    unlistenEngine = null;
    if (fn) {
      try {
        fn();
      } catch {
        // Ignore teardown errors from already-closed listeners.
      }
    }
    const lockFn = unlistenLockRejections;
    unlistenLockRejections = null;
    if (lockFn) {
      try {
        lockFn();
      } catch {
        // Ignore teardown errors.
      }
    }
    const lockStatusFn = unlistenLockStatus;
    unlistenLockStatus = null;
    if (lockStatusFn) {
      try {
        lockStatusFn();
      } catch {
        // Ignore teardown errors.
      }
    }
  };

  const start = async (): Promise<() => void> => {
    disposed = false;
    subscribeEpoch += 1;
    const mySubEpoch = subscribeEpoch;
    releaseEngineListeners();

    const unlisten = await bridge.subscribeEngineEvents(eventHandlers);

    if (disposed || mySubEpoch !== subscribeEpoch) {
      try {
        unlisten();
      } catch {
        // Ignore teardown errors when unmounted during async subscription.
      }
      return () => {};
    }

    unlistenEngine = unlisten;
    unlistenLockRejections = onClientLockRejected((lockErr) => {
      reportClientLockRejection(lockErr);
    });
    unlistenLockStatus = onClientLockStatusUpdated((status) => {
      setClientLockStatus(status);
    });
    let stopped = false;
    return () => {
      if (stopped) return;
      stopped = true;
      if (mySubEpoch === subscribeEpoch) {
        releaseEngineListeners();
      } else {
        try {
          unlisten();
        } catch {
          // Ignore already cleaned listener.
        }
      }
    };
  };

  const clearHydrateLoadingIfCurrent = (myHydrateEpoch: number): void => {
    if (!disposed && myHydrateEpoch === hydrateEpoch && snapshot.loading) {
      setState((prev) => (prev.loading ? { ...prev, loading: false } : prev));
    }
  };

  /**
   * Reconciles incoming `AuthSessionState` with `activeAccountId` (C15).
   * Whenever the authenticated identity changes (login, logout, account switch, or
   * server change), advances `accountGeneration` and IMMEDIATELY AND SYNCHRONOUSLY
   * clears all account-bound state BEFORE any async refresh is dispatched.
   */
  const reconcileAuthState = (
    nextAuth: AuthSessionState
  ): { changed: boolean; generation: number } => {
    const nextAccountId = deriveAccountIdentityKey(nextAuth);
    if (nextAccountId === activeAccountId) {
      setState((prev) =>
        prev.auth.authenticated === nextAuth.authenticated &&
        prev.auth.server_url === nextAuth.server_url &&
        prev.auth.connection_state === nextAuth.connection_state &&
        prev.auth.user?.user_id === nextAuth.user?.user_id &&
        prev.auth.user?.account === nextAuth.user?.account &&
        prev.auth.user?.display_name === nextAuth.user?.display_name
          ? prev
          : { ...prev, auth: nextAuth }
      );
      return { changed: false, generation: accountGeneration };
    }

    const wasAuthenticated = activeAccountId !== null;
    const isLoggingOut = wasAuthenticated && nextAccountId === null;

    accountGeneration += 1;
    activeAccountId = nextAccountId;
    devicesFetchEpoch += 1;
    favoritesFetchEpoch += 1;
    remarksFetchEpoch += 1;
    clearLastRedeemedAssist();

    const clearedGrantSessionId =
      snapshot.activeGrant?.session_id ?? snapshot.redeemedAssist?.grant.session_id ?? null;
    const shouldClearSession =
      isLoggingOut ||
      (clearedGrantSessionId !== null &&
        (snapshot.activeSession?.session_id === clearedGrantSessionId ||
          snapshot.connection?.sessionId === clearedGrantSessionId));

    if (shouldClearSession) {
      connectEpoch += 1;
      activeConnectEpoch = null;
      retireCurrentTracking(snapshot.connection?.targetDeviceId ?? null);
    }

    setState((prev) => ({
      ...prev,
      auth: nextAuth,
      devices: [],
      favorites: [],
      deviceRemarks: {},
      activeGrant: null,
      redeemedAssist: null,
      assistIdentity: null,
      assistTicket: null,
      portForwardRules: {},
      transfers: [],
      trustedHosts: prev.trustedHosts.filter(
        (host) => host.origin !== "same_account" && !host.account_id
      ),
      activeSession: shouldClearSession ? null : prev.activeSession,
      connection: shouldClearSession ? null : prev.connection,
    }));

    return { changed: true, generation: accountGeneration };
  };

  const setAuthState = (nextAuth: AuthSessionState): boolean => {
    authActionEpoch += 1;
    authSyncEpoch += 1;
    return reconcileAuthState(nextAuth).changed;
  };

  const syncAuthState = async (): Promise<AuthSessionState> => {
    authSyncEpoch += 1;
    const myAuthSyncEpoch = authSyncEpoch;
    try {
      const nextAuth = await bridge.fetchAuthState();
      if (disposed || myAuthSyncEpoch !== authSyncEpoch) {
        return snapshot.auth;
      }
      reconcileAuthState(nextAuth);
      return nextAuth;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const hydrate = async (): Promise<void> => {
    hydrateEpoch += 1;
    const myHydrateEpoch = hydrateEpoch;
    authSyncEpoch += 1;
    const myAuthSyncEpoch = authSyncEpoch;

    setState((prev) => ({
      ...prev,
      runtime: bridge.isTauriRuntime() ? "tauri" : "browser_preview",
      loading: true,
      lastError: null,
    }));

    let capturedAccountGen = accountGeneration;
    let accountChanged = false;

    try {
      // Phase 1: Resolve auth identity FIRST and synchronously purge account-bound
      // state upon any identity change BEFORE issuing account-scoped fetches (C15).
      const auth = await bridge.fetchAuthState();

      if (
        disposed ||
        myHydrateEpoch !== hydrateEpoch ||
        myAuthSyncEpoch !== authSyncEpoch
      ) {
        clearHydrateLoadingIfCurrent(myHydrateEpoch);
        return;
      }

      const reconciled = reconcileAuthState(auth);
      capturedAccountGen = reconciled.generation;
      accountChanged = reconciled.changed;

      devicesFetchEpoch += 1;
      const myDevicesEpoch = devicesFetchEpoch;
      favoritesFetchEpoch += 1;
      const myFavEpoch = favoritesFetchEpoch;
      remarksFetchEpoch += 1;
      const myRemarksEpoch = remarksFetchEpoch;
      const capturedHostControlledEpoch = hostControlledEventEpoch;
      const capturedHostRuntimeStatusEpoch = hostRuntimeStatusEventEpoch;
      const capturedLocalHostEpoch = localHostEventEpoch;

      const [
        authPolicy,
        qualityPreset,
        devices,
        localHost,
        hostRuntimeStatus,
        hostControlledSnap,
        trustedHosts,
        trustedClients,
        activeSession,
      ] = await Promise.all([
        bridge.fetchAuthPolicy(),
        bridge.fetchQualityPreset(),
        bridge.fetchDevices(),
        bridge.fetchLocalHostState(),
        bridge.fetchHostStatus().catch(() => null),
        bridge.getHostControlledState
          ? bridge.getHostControlledState().catch(() => null)
          : Promise.resolve(null),
        bridge.listTrustedHosts(),
        bridge.listTrustedClients().catch(() => []),
        bridge.getActiveSession().catch(() => null),
      ]);

      // Reject stale response if account identity changed or a newer hydrate superseded us.
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myHydrateEpoch !== hydrateEpoch
      ) {
        clearHydrateLoadingIfCurrent(myHydrateEpoch);
        return;
      }

      // Optional Wave 2 v3 queries degrade cleanly when not yet registered in native binary.
      const [assistRes, favRes, remarkRes, prefsRes, lockRes] = await Promise.all([
        callWithGracefulDegradation(
          "assist_get_identity",
          () => bridge.assistGetIdentity(),
          null
        ),
        callWithGracefulDegradation("favorite_list", () => bridge.favoriteList(), []),
        callWithGracefulDegradation(
          "device_remark_list",
          () => bridge.deviceRemarkList(),
          {}
        ),
        callWithGracefulDegradation(
          "desktop_prefs_get",
          () => bridge.desktopPrefsGet(),
          null
        ),
        callWithGracefulDegradation(
          "client_lock_status",
          () => bridge.clientLockStatus(),
          null
        ),
      ]);

      // Reject stale response if account identity changed while v3 fetches were in flight (C15).
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myHydrateEpoch !== hydrateEpoch
      ) {
        clearHydrateLoadingIfCurrent(myHydrateEpoch);
        return;
      }

      const unavailable = new Set<string>();
      for (const res of [assistRes, favRes, remarkRes, prefsRes, lockRes]) {
        if (!res.ok && res.unavailable) {
          unavailable.add(res.error.command);
        }
      }

      if (activeSession?.session_id) {
        activeSessionId = activeSession.session_id;
      }

      const lockReadFailedUnexpectedly = !lockRes.ok && !lockRes.unavailable;
      const nextClientLock: ClientLockStatus | null = lockRes.ok
        ? normalizeClientLockStatus(lockRes.value)
        : lockReadFailedUnexpectedly
          ? {
              enabled: true,
              locked: true,
              corrupted: true,
              algorithm: "argon2id",
              updated_at: null,
            }
          : snapshot.clientLock;

      setState((prev) => {
        const hostControlledFresh = capturedHostControlledEpoch === hostControlledEventEpoch;
        const nextHostControlled: HostControlledSnapshot =
          hostControlledFresh && hostControlledSnap
            ? {
                active_sessions: Math.max(0, hostControlledSnap.active_sessions ?? 0),
                controllers: Array.isArray(hostControlledSnap.controllers)
                  ? hostControlledSnap.controllers
                  : [],
                started_at_ms:
                  (hostControlledSnap.active_sessions ?? 0) > 0
                    ? hostControlledSnap.started_at_ms ?? null
                    : null,
              }
            : prev.hostControlled;
        const nextHostControlledAuthoritative =
          (hostControlledFresh && hostControlledSnap !== null) ||
          prev.hostControlledAuthoritative;

        // Guard related host-session hydration fields so stale pre-disconnect hydrate responses
        // cannot resurrect `active_sessions > 0` or `connected: true` after a newer push arrived.
        const nextLocalHost =
          capturedLocalHostEpoch !== localHostEventEpoch
            ? prev.localHost
            : nextHostControlledAuthoritative
              ? { ...localHost, active_sessions: nextHostControlled.active_sessions }
              : localHost;

        const nextHostRuntimeStatus =
          capturedHostRuntimeStatusEpoch !== hostRuntimeStatusEventEpoch
            ? prev.hostRuntimeStatus
            : hostRuntimeStatus && nextHostControlledAuthoritative
              ? { ...hostRuntimeStatus, active_sessions: nextHostControlled.active_sessions }
              : hostRuntimeStatus;

        const nextTrustedClients =
          nextHostControlledAuthoritative && nextHostControlled.active_sessions === 0
            ? trustedClients.map((c) => (c.connected ? { ...c, connected: false } : c))
            : trustedClients;

        return {
          ...prev,
          runtime: bridge.isTauriRuntime() ? "tauri" : "browser_preview",
          hydrated: true,
          loading: false,
          auth,
          authPolicy,
          qualityPreset,
          devices: myDevicesEpoch === devicesFetchEpoch ? devices : prev.devices,
          localHost: nextLocalHost,
          hostRuntimeStatus: nextHostRuntimeStatus,
          hostControlled: nextHostControlled,
          hostControlledAuthoritative: nextHostControlledAuthoritative,
          trustedHosts,
          trustedClients: nextTrustedClients,
          activeSession,
          assistIdentity: assistRes.ok
            ? assistRes.value
            : accountChanged
              ? null
              : prev.assistIdentity,
          favorites:
            myFavEpoch === favoritesFetchEpoch
              ? favRes.ok
                ? favRes.value
                : accountChanged
                  ? []
                  : prev.favorites
              : prev.favorites,
          deviceRemarks:
            myRemarksEpoch === remarksFetchEpoch
              ? remarkRes.ok
                ? remarkRes.value
                : accountChanged
                  ? {}
                  : prev.deviceRemarks
              : prev.deviceRemarks,
          desktopPrefs: prefsRes.ok ? prefsRes.value : prev.desktopPrefs,
          controllerToolConsent:
            prefsRes.ok && prefsRes.value?.controller_tool_permissions
              ? normalizeControllerToolConsentMap(prefsRes.value.controller_tool_permissions) ??
                prev.controllerToolConsent
              : prev.controllerToolConsent,
          clientLock: nextClientLock,
          unavailableCommands: Array.from(unavailable),
          notices: lockReadFailedUnexpectedly
            ? appendNotice(
                prev.notices,
                "error",
                "本地客户端锁定文件损坏",
                lockRes.error.message || "本地客户端锁定文件损坏，已按安全策略保持锁定"
              )
            : prev.notices,
        };
      });
    } catch (err) {
      const message = formatErrorMessage(err);
      if (isClientLockedError(err)) {
        const fetchedLock = await bridge.clientLockStatus().catch(() => null);
        const corrupted = Boolean(fetchedLock?.corrupted) || isClientLockCorruptedError(err);
        const failClosedLock: ClientLockStatus = fetchedLock
          ? {
              ...fetchedLock,
              enabled: true,
              locked: true,
              corrupted,
            }
          : {
              enabled: true,
              locked: true,
              corrupted,
              algorithm: "argon2id",
              updated_at: null,
            };
        setState((prev) => ({
          ...prev,
          loading: false,
          clientLock: failClosedLock,
          lastError: message,
          notices: appendNotice(
            prev.notices,
            "error",
            corrupted ? "本地客户端锁定文件损坏" : "客户端已锁定",
            message
          ),
        }));
        throw err;
      }
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myHydrateEpoch !== hydrateEpoch
      ) {
        clearHydrateLoadingIfCurrent(myHydrateEpoch);
        return;
      }
      setState((prev) => ({
        ...prev,
        loading: false,
        lastError: message,
        notices: appendNotice(prev.notices, "error", "初始化桌面状态失败", message),
      }));
      throw err;
    }
  };

  const dispose = (): void => {
    disposed = true;
    subscribeEpoch += 1;
    connectEpoch += 1;
    hydrateEpoch += 1;
    authSyncEpoch += 1;
    authActionEpoch += 1;
    devicesFetchEpoch += 1;
    favoritesFetchEpoch += 1;
    remarksFetchEpoch += 1;
    hostControlledEventEpoch += 1;
    hostRuntimeStatusEventEpoch += 1;
    localHostEventEpoch += 1;
    activeConnectEpoch = null;
    releaseEngineListeners();
  };

  const bindAttempt = (attemptId: string, sessionId: string | null = null): void => {
    const cleanAttempt = cleanOptionalId(attemptId);
    if (!cleanAttempt) return;
    if (activeBackendAttemptId && activeBackendAttemptId !== cleanAttempt) {
      addBounded(retiredAttemptIds, activeBackendAttemptId);
    }
    if (activeSessionId && sessionId && activeSessionId !== sessionId) {
      addBounded(retiredSessionIds, activeSessionId);
    }
    retiredAttemptIds.delete(cleanAttempt);
    activeBackendAttemptId = cleanAttempt;
    if (sessionId) {
      retiredSessionIds.delete(sessionId);
      activeSessionId = sessionId;
    }
    setState((prev) =>
      prev.connection
        ? {
            ...prev,
            connection: {
              ...prev.connection,
              backendAttemptId: cleanAttempt,
              sessionId: sessionId ?? prev.connection.sessionId,
            },
          }
        : prev
    );
  };

  const setActiveGrant = (grant: SessionGrant | null): void => {
    setState((prev) => ({ ...prev, activeGrant: grant }));
  };

  const setRedeemedAssist = (response: AssistRedeemResponse | null): void => {
    if (!response) {
      if (snapshot.redeemedAssist) {
        clearLastRedeemedAssist(snapshot.redeemedAssist.grant.session_id);
      }
      setState((prev) => ({
        ...prev,
        redeemedAssist: null,
        activeGrant:
          prev.redeemedAssist &&
          prev.activeGrant?.session_id === prev.redeemedAssist.grant.session_id
            ? null
            : prev.activeGrant,
      }));
      return;
    }

    const nextRedeemed: RedeemedAssistState = {
      assist_id: response.assist_id,
      target_device_id: response.target_device_id,
      target_spki_sha256: response.target_spki_sha256 ?? null,
      grant: response.grant,
      redeemed_at: now().toISOString(),
    };
    setState((prev) => ({
      ...prev,
      redeemedAssist: nextRedeemed,
      activeGrant: response.grant,
    }));
  };

  const redeemAssistCode = async (
    request: AssistRedeemRequest
  ): Promise<AssistRedeemResponse> => {
    const capturedAccountGen = accountGeneration;
    try {
      const response = await bridge.assistRedeem(request);
      if (disposed || capturedAccountGen !== accountGeneration) {
        clearLastRedeemedAssist(response.grant.session_id);
        throw new Error("当前账号状态已变更，已丢弃过期的远程协助授权");
      }
      setRedeemedAssist(response);
      return response;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const startConnection = async (
    request: SessionRequest,
    options?: StartConnectionOptions
  ): Promise<NativeSessionDescriptor | null> => {
    connectEpoch += 1;
    const myEpoch = connectEpoch;
    const capturedAccountGen = accountGeneration;
    const hadPreviousAttempt =
      activeConnectEpoch !== null ||
      snapshot.activeSession !== null ||
      (snapshot.connection !== null &&
        snapshot.connection.stage !== "ended" &&
        snapshot.connection.stage !== "failed");

    retireCurrentTracking(null);
    cancelledUnboundTargets.delete(request.target_device_id);
    activeConnectEpoch = myEpoch;

    const nowMs = now().getTime();
    const explicitGrant = options?.grant;
    const storeRedeemedForTarget =
      snapshot.redeemedAssist?.target_device_id === request.target_device_id &&
      isGrantUsable(snapshot.redeemedAssist.grant, nowMs)
        ? snapshot.redeemedAssist
        : null;
    const storeGrantForTarget =
      snapshot.activeGrant?.target_device_id === request.target_device_id &&
      isGrantUsable(snapshot.activeGrant, nowMs)
        ? snapshot.activeGrant
        : null;

    const effectiveGrant =
      explicitGrant !== undefined
        ? explicitGrant
        : storeRedeemedForTarget?.grant ?? storeGrantForTarget ?? null;

    const bridgeCachedAssist = effectiveGrant
      ? getLastRedeemedAssist(effectiveGrant.session_id) ??
        getLastRedeemedAssist(request.target_device_id)
      : null;
    const matchedBridgeAssist =
      bridgeCachedAssist &&
      bridgeCachedAssist.target_device_id === request.target_device_id &&
      (!effectiveGrant || bridgeCachedAssist.grant.session_id === effectiveGrant.session_id)
        ? bridgeCachedAssist
        : null;
    const matchedStoreAssist =
      storeRedeemedForTarget &&
      (!effectiveGrant || storeRedeemedForTarget.grant.session_id === effectiveGrant.session_id)
        ? storeRedeemedForTarget
        : null;

    const effectiveAssistId =
      cleanOptionalId(options?.assistId) ??
      matchedStoreAssist?.assist_id ??
      matchedBridgeAssist?.assist_id ??
      null;
    const effectiveTargetSpki =
      cleanOptionalId(options?.targetSpkiSha256) ??
      matchedStoreAssist?.target_spki_sha256 ??
      cleanOptionalId(matchedBridgeAssist?.target_spki_sha256) ??
      null;

    const clientAttemptId = cleanOptionalId(options?.attemptId) ?? generateId();
    if (options?.attemptId) {
      activeBackendAttemptId = clientAttemptId;
    }

    const startedAt = now().toISOString();
    setState((prev) => ({
      ...prev,
      activeGrant: explicitGrant !== undefined ? explicitGrant : effectiveGrant ?? prev.activeGrant,
      redeemedAssist:
        matchedStoreAssist ??
        (matchedBridgeAssist
          ? {
              assist_id: matchedBridgeAssist.assist_id,
              target_device_id: matchedBridgeAssist.target_device_id,
              target_spki_sha256: matchedBridgeAssist.target_spki_sha256 ?? null,
              grant: matchedBridgeAssist.grant,
              redeemed_at: startedAt,
            }
          : prev.redeemedAssist),
      lastError: null,
      connection: {
        attemptId: clientAttemptId,
        backendAttemptId: options?.attemptId ? clientAttemptId : null,
        targetDeviceId: request.target_device_id,
        viewOnly: request.view_only,
        virtualDisplay: request.virtual_display,
        sessionId: effectiveGrant?.session_id ?? null,
        stage: "connecting",
        message: "正在建立远程连接…",
        lastSeq: 0,
        firstFramePresented: false,
        overlayVisible: true,
        error: null,
        startedAt,
        updatedAt: startedAt,
      },
    }));

    if (hadPreviousAttempt) {
      try {
        await bridge.stopRemoteSession();
      } catch {
        // Proceed with the newer attempt even if stopping the stale session failed.
      }
      if (myEpoch !== connectEpoch || capturedAccountGen !== accountGeneration) {
        return null;
      }
    }

    try {
      const startOptions: StartRemoteSessionOptions | undefined =
        effectiveGrant || effectiveAssistId || effectiveTargetSpki
          ? {
              sessionGrant: effectiveGrant,
              assistId: effectiveAssistId,
              targetSpkiSha256: effectiveTargetSpki,
            }
          : undefined;
      const descriptor = startOptions
        ? await bridge.startRemoteSession(request, startOptions)
        : await bridge.startRemoteSession(request);

      if (myEpoch !== connectEpoch || capturedAccountGen !== accountGeneration) {
        addBounded(retiredSessionIds, descriptor.session_id);
        // Only tear down if no newer connection has superseded us.
        if (activeConnectEpoch === null) {
          await bridge.stopRemoteSession().catch(() => {});
        }
        return null;
      }

      activeSessionId = descriptor.session_id;
      const updatedAt = now().toISOString();
      setState((prev) => {
        const currentConn = prev.connection;
        const alreadyPresented = Boolean(currentConn?.firstFramePresented);
        return {
          ...prev,
          activeSession: descriptor,
          connection: currentConn
            ? {
                ...currentConn,
                sessionId: descriptor.session_id,
                stage: alreadyPresented ? "presented" : "streaming",
                overlayVisible: alreadyPresented ? false : currentConn.overlayVisible,
                updatedAt,
              }
            : null,
        };
      });

      return descriptor;
    } catch (err) {
      if (myEpoch !== connectEpoch || capturedAccountGen !== accountGeneration) {
        // Stale rejection from a cancelled, superseded, or cross-account connection attempt.
        reportClientLockRejection(err);
        return null;
      }

      reportClientLockRejection(err);
      const message = formatErrorMessage(err);
      activeConnectEpoch = null;
      retireCurrentTracking(null);
      const updatedAt = now().toISOString();

      setState((prev) => ({
        ...prev,
        activeSession: null,
        lastError: message,
        connection: prev.connection
          ? {
              ...prev.connection,
              stage: "failed",
              message,
              error: message,
              overlayVisible: true,
              updatedAt,
            }
          : null,
        notices: isClientLockedError(err)
          ? prev.notices
          : appendNotice(prev.notices, "error", "建立远程会话失败", message),
      }));
      throw err;
    }
  };

  const connectViaAssistCode = async (
    request: AssistRedeemRequest,
    options?: ConnectViaAssistOptions
  ): Promise<{ redeem: AssistRedeemResponse; session: NativeSessionDescriptor | null }> => {
    const redeem = await redeemAssistCode(request);
    const viewOnly = !redeem.grant.allowed_permissions.input;
    const sessionRequest: SessionRequest = {
      target_device_id: redeem.target_device_id,
      quality: options?.quality ?? snapshot.qualityPreset,
      view_only: viewOnly,
      virtual_display: Boolean(options?.virtualDisplay),
      client_width: options?.clientWidth ?? 1920,
      client_height: options?.clientHeight ?? 1080,
      client_fps: options?.clientFps ?? 60,
      controller_spki_sha256:
        cleanOptionalId(redeem.grant.controller_spki_sha256) ??
        cleanOptionalId(request.controller_spki_sha256) ??
        undefined,
      requested_permissions: {
        view: redeem.grant.allowed_permissions.view,
        input: viewOnly ? false : redeem.grant.allowed_permissions.input,
        tools: { ...redeem.grant.allowed_permissions.tools },
      },
    };
    const session = await startConnection(sessionRequest, {
      grant: redeem.grant,
      assistId: redeem.assist_id,
      targetSpkiSha256: redeem.target_spki_sha256 ?? null,
      attemptId: options?.attemptId,
    });
    return { redeem, session };
  };

  const cancelConnection = async (): Promise<void> => {
    connectEpoch += 1;
    const targetToGuard = snapshot.connection?.targetDeviceId ?? null;
    activeConnectEpoch = null;
    retireCurrentTracking(targetToGuard);
    if (snapshot.redeemedAssist) {
      clearLastRedeemedAssist(snapshot.redeemedAssist.grant.session_id);
    }

    setState((prev) => ({
      ...prev,
      activeSession: null,
      activeGrant: null,
      redeemedAssist: null,
      connection: null,
    }));

    await bridge.stopRemoteSession().catch(() => {});
  };

  const stopSession = async (): Promise<void> => {
    await cancelConnection();
  };

  const setControllerToolConsentLocal = (
    controllerSpkiSha256: string,
    tools: ToolPermission | null
  ): void => {
    const key = normalizeControllerSpki(controllerSpkiSha256);
    if (!key) return;
    setState((prev) => {
      const nextConsent = { ...prev.controllerToolConsent };
      if (tools === null) {
        delete nextConsent[key];
      } else {
        nextConsent[key] = normalizeToolPermission(tools);
      }
      return {
        ...prev,
        controllerToolConsent: nextConsent,
      };
    });
  };

  const updateControllerToolConsent = async (
    controllerSpkiSha256: string,
    tools: ToolPermission
  ): Promise<DesktopPreferences> => {
    const key = normalizeControllerSpki(controllerSpkiSha256);
    if (!key) {
      throw new Error("缺少有效的控制端 SPKI 证书指纹，无法更新工具权限");
    }
    const normalizedTools = normalizeToolPermission(tools);
    try {
      const updatedPrefs = await bridge.desktopPrefsUpdate({
        controller_tool_consent: {
          controller_spki_sha256: key,
          tools: normalizedTools,
        },
      });
      const hydratedMap = normalizeControllerToolConsentMap(
        updatedPrefs?.controller_tool_permissions
      );
      setState((prev) => ({
        ...prev,
        desktopPrefs: updatedPrefs,
        controllerToolConsent: {
          ...(hydratedMap ?? prev.controllerToolConsent),
          [key]: normalizedTools,
        },
      }));
      return updatedPrefs;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const respondToIncomingLanPair = async (
    requestId: string,
    decision: LanPairDecision,
    toolPermission?: ToolPermission | null
  ): Promise<void> => {
    const effectiveTools: ToolPermission =
      decision.action === "reject"
        ? { ...TOOL_PERMISSION_NONE }
        : normalizeToolPermission(toolPermission);
    const matchingSpki =
      snapshot.incomingLanPair?.request_id === requestId
        ? normalizeControllerSpki(snapshot.incomingLanPair.client_spki_sha256)
        : null;
    try {
      await bridge.respondLanPair(requestId, decision, effectiveTools);
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
    setState((prev) => {
      const nextConsent = { ...prev.controllerToolConsent };
      if (matchingSpki) {
        if (decision.action === "reject") {
          delete nextConsent[matchingSpki];
        } else {
          nextConsent[matchingSpki] = { ...effectiveTools };
        }
      }
      return {
        ...prev,
        controllerToolConsent: nextConsent,
        incomingLanPair:
          prev.incomingLanPair?.request_id === requestId ? null : prev.incomingLanPair,
      };
    });
  };

  const setAllowRemote = async (allow: boolean): Promise<LocalHostState> => {
    try {
      const updated = await bridge.updateAllowRemote(allow);
      setState((prev) => ({ ...prev, localHost: updated }));
      return updated;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const refreshDevices = async (): Promise<DeviceInfo[]> => {
    const capturedAccountGen = accountGeneration;
    devicesFetchEpoch += 1;
    const myFetchEpoch = devicesFetchEpoch;
    try {
      const devices = await bridge.refreshDevices();
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== devicesFetchEpoch
      ) {
        return snapshot.devices;
      }
      setState((prev) => ({ ...prev, devices }));
      return devices;
    } catch (err) {
      reportClientLockRejection(err);
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== devicesFetchEpoch
      ) {
        return snapshot.devices;
      }
      throw err;
    }
  };

  const refreshPartnerFavorites = async (): Promise<PartnerFavorite[]> => {
    const capturedAccountGen = accountGeneration;
    favoritesFetchEpoch += 1;
    const myFetchEpoch = favoritesFetchEpoch;
    try {
      const favorites = await bridge.favoriteList();
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== favoritesFetchEpoch
      ) {
        return snapshot.favorites;
      }
      setState((prev) => ({ ...prev, favorites }));
      return favorites;
    } catch (err) {
      reportClientLockRejection(err);
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== favoritesFetchEpoch
      ) {
        return snapshot.favorites;
      }
      throw err;
    }
  };

  const refreshDeviceRemarks = async (): Promise<Record<string, string>> => {
    const capturedAccountGen = accountGeneration;
    remarksFetchEpoch += 1;
    const myFetchEpoch = remarksFetchEpoch;
    try {
      const deviceRemarks = await bridge.deviceRemarkList();
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== remarksFetchEpoch
      ) {
        return snapshot.deviceRemarks;
      }
      setState((prev) => ({ ...prev, deviceRemarks }));
      return deviceRemarks;
    } catch (err) {
      reportClientLockRejection(err);
      if (
        disposed ||
        capturedAccountGen !== accountGeneration ||
        myFetchEpoch !== remarksFetchEpoch
      ) {
        return snapshot.deviceRemarks;
      }
      throw err;
    }
  };

  const refreshAccountScopedSlices = async (expectedGen: number): Promise<void> => {
    if (disposed || expectedGen !== accountGeneration) {
      return;
    }
    await Promise.allSettled([
      refreshDevices(),
      refreshPartnerFavorites(),
      refreshDeviceRemarks(),
    ]);
  };

  const loginAccount = async (account: string, password: string): Promise<AuthResponse> => {
    authActionEpoch += 1;
    const myAuthActionEpoch = authActionEpoch;
    try {
      const authRes = await bridge.loginAccount(account, password);
      if (disposed || myAuthActionEpoch !== authActionEpoch) {
        return authRes;
      }
      authSyncEpoch += 1;
      const { generation } = reconcileAuthState({
        authenticated: true,
        server_url: snapshot.auth.server_url,
        user: authRes.user,
        connection_state: "connected",
      });
      await refreshAccountScopedSlices(generation);
      return authRes;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const registerAccount = async (
    account: string,
    password: string,
    displayName?: string
  ): Promise<AuthResponse> => {
    authActionEpoch += 1;
    const myAuthActionEpoch = authActionEpoch;
    try {
      const authRes = await bridge.registerAccount(account, password, displayName);
      if (disposed || myAuthActionEpoch !== authActionEpoch) {
        return authRes;
      }
      authSyncEpoch += 1;
      const { generation } = reconcileAuthState({
        authenticated: true,
        server_url: snapshot.auth.server_url,
        user: authRes.user,
        connection_state: "connected",
      });
      await refreshAccountScopedSlices(generation);
      return authRes;
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const logoutAccount = async (): Promise<void> => {
    authActionEpoch += 1;
    const myAuthActionEpoch = authActionEpoch;
    try {
      await bridge.logoutAccount();
      if (disposed || myAuthActionEpoch !== authActionEpoch) {
        return;
      }
      authSyncEpoch += 1;
      const { changed, generation } = reconcileAuthState({
        authenticated: false,
        server_url: snapshot.auth.server_url,
        user: null,
        connection_state: "disconnected",
      });
      if (!changed) {
        connectEpoch += 1;
        activeConnectEpoch = null;
        retireCurrentTracking(snapshot.connection?.targetDeviceId ?? null);
        clearLastRedeemedAssist();
        setState((prev) => ({
          ...prev,
          activeSession: null,
          activeGrant: null,
          redeemedAssist: null,
          connection: null,
        }));
      }
      await refreshAccountScopedSlices(generation);
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const sendHostSas = async (): Promise<void> => {
    try {
      await bridge.sendHostSas();
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const confirmQrLogin = async (qrId: string): Promise<QrSessionConfirmResponse> => {
    try {
      return await bridge.confirmQrLogin(qrId);
    } catch (err) {
      reportClientLockRejection(err);
      throw err;
    }
  };

  const dismissNotice = (id: number): void => {
    setState((prev) => ({
      ...prev,
      notices: prev.notices.filter((item) => item.id !== id),
    }));
  };

  const getCapabilitiesGate = (
    hostCaps?: HostCapabilities | null,
    grant?: SessionGrantLike | null,
    options?: CapabilitiesGateOptions
  ): CapabilitiesGateMap => {
    const resolvedHostCaps =
      hostCaps !== undefined ? hostCaps : snapshot.hostRuntimeStatus?.capabilities ?? null;
    const resolvedGrant = grant !== undefined ? grant : snapshot.activeGrant;
    return capabilitiesGate(resolvedHostCaps, resolvedGrant, options);
  };

  return {
    getSnapshot: () => snapshot,
    getServerSnapshot: () => snapshot,
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    start,
    hydrate,
    dispose,
    getAccountGeneration: () => accountGeneration,
    setAuthState,
    syncAuthState,
    loginAccount,
    registerAccount,
    logoutAccount,
    startConnection,
    cancelConnection,
    stopSession,
    bindAttempt,
    setActiveGrant,
    setRedeemedAssist,
    redeemAssistCode,
    connectViaAssistCode,
    reportClientLockRejection,
    setClientLockStatus,
    handleSessionStatus,
    handleSessionEnded,
    respondToIncomingLanPair,
    updateControllerToolConsent,
    setControllerToolConsentLocal,
    setAllowRemote,
    refreshDevices,
    refreshPartnerFavorites,
    refreshDeviceRemarks,
    sendHostSas,
    confirmQrLogin,
    dismissNotice,
    getCapabilitiesGate,
  };
}

/** Default singleton desktop store used by the React application shell. */
export const desktopStore: DesktopStore = createDesktopStore();

/**
 * Subscribes a React component to the reactive desktop store via `useSyncExternalStore`.
 */
export function useDesktopStore(store: DesktopStore = desktopStore): DesktopStoreState {
  return useSyncExternalStore(store.subscribe, store.getSnapshot, store.getServerSnapshot);
}

/**
 * Subscribes a React component to a derived slice via `useSyncExternalStore`.
 * Callers should return primitives or referentially stable values from `selector`.
 */
export function useDesktopSelector<T>(
  selector: (snapshot: DesktopStoreState) => T,
  store: DesktopStore = desktopStore
): T {
  return useSyncExternalStore(
    store.subscribe,
    () => selector(store.getSnapshot()),
    () => selector(store.getServerSnapshot())
  );
}

/**
 * Mounts real Tauri event listeners BEFORE initial hydration and guarantees 100% listener cleanup
 * on unmount, preventing live disconnect events from racing ahead of subscription registration.
 */
export function useDesktopStoreLifecycle(store: DesktopStore = desktopStore): void {
  useEffect(() => {
    let cancelled = false;
    let stopEvents: (() => void) | null = null;

    const boot = async () => {
      try {
        const unlisten = await store.start();
        if (cancelled) {
          unlisten();
          return;
        }
        stopEvents = unlisten;
      } catch {
        // Subscription failures are surfaced cleanly without crashing mount.
      }
      if (cancelled) return;
      try {
        await store.hydrate();
      } catch {
        // Hydration failures are recorded in store.lastError / notices.
      }
    };

    void boot();

    return () => {
      cancelled = true;
      stopEvents?.();
      stopEvents = null;
      store.dispose();
    };
  }, [store]);
}
