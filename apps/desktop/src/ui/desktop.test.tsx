import { createElement, Fragment, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const { invokeMock, listenMock, showToastMock, onDragDropMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  listenMock: vi.fn(),
  showToastMock: vi.fn(),
  onDragDropMock: vi.fn(async () => () => {}),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: invokeMock,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: listenMock,
}));

vi.mock("@tauri-apps/api/webview", () => ({
  getCurrentWebview: () => ({
    onDragDropEvent: onDragDropMock,
  }),
}));

vi.mock("@pikoloo/darwin-ui", () => {
  const PassThrough = ({ children }: { children?: ReactNode }) =>
    createElement(Fragment, null, children);
  return {
    AlertProvider: PassThrough,
    OverlayProvider: PassThrough,
    ToastProvider: PassThrough,
    TooltipProvider: PassThrough,
    useToast: () => ({ showToast: showToastMock }),
    Badge: ({ children }: { children?: ReactNode }) =>
      createElement("span", { "data-badge": "true" }, children),
    Button: ({
      children,
      loading,
      loadingText,
      variant: _variant,
      size: _size,
      fullWidth: _fullWidth,
      ...rest
    }: Record<string, unknown> & {
      children?: ReactNode;
      loading?: boolean;
      loadingText?: string;
    }) => createElement("button", rest, loading && loadingText ? loadingText : children),
    Card: ({ children, ...rest }: Record<string, unknown> & { children?: ReactNode }) =>
      createElement("div", rest, children),
    Input: (props: Record<string, unknown>) => createElement("input", props),
    Select: ({
      value,
      options,
    }: {
      value?: string;
      options?: Array<{ value: string; label: string }>;
    }) =>
      createElement(
        "select",
        { value, readOnly: true },
        (options ?? []).map((opt) =>
          createElement("option", { key: opt.value, value: opt.value }, opt.label)
        )
      ),
    Switch: ({
      checked,
      disabled,
      "aria-label": ariaLabel,
    }: {
      checked?: boolean;
      disabled?: boolean;
      "aria-label"?: string;
    }) =>
      createElement("input", {
        type: "checkbox",
        checked: Boolean(checked),
        disabled: Boolean(disabled),
        readOnly: true,
        "aria-label": ariaLabel,
      }),
    Popover: PassThrough,
    PopoverTrigger: PassThrough,
    PopoverContent: ({ children }: { children?: ReactNode }) =>
      createElement("div", { "data-popover": "true" }, children),
    Tooltip: PassThrough,
    TooltipTrigger: PassThrough,
    TooltipContent: ({ children }: { children?: ReactNode }) =>
      createElement("span", { "data-tooltip": "true" }, children),
    DropdownMenu: PassThrough,
    DropdownMenuTrigger: PassThrough,
    DropdownMenuContent: ({ children }: { children?: ReactNode }) =>
      createElement("div", { "data-menu": "true" }, children),
    DropdownMenuItem: ({ children }: { children?: ReactNode }) =>
      createElement("div", { role: "menuitem" }, children),
    Dialog: ({ open, children }: { open?: boolean; children?: ReactNode }) =>
      open ? createElement("div", { role: "dialog" }, children) : null,
    DialogBody: ({ children }: { children?: ReactNode }) => createElement("div", null, children),
    DialogClose: () => null,
    DialogContent: ({ children }: { children?: ReactNode }) => createElement("div", null, children),
    DialogHeader: ({ children }: { children?: ReactNode }) => createElement("div", null, children),
    DialogTitle: ({ children }: { children?: ReactNode }) => createElement("h2", null, children),
    Tabs: ({ children }: { children?: ReactNode }) => createElement("div", null, children),
    TabsList: ({ children }: { children?: ReactNode }) =>
      createElement("div", { role: "tablist" }, children),
    TabsTrigger: ({ children, value }: { children?: ReactNode; value?: string }) =>
      createElement("button", { role: "tab", "data-value": value }, children),
  };
});

import { AlertProvider, OverlayProvider, ToastProvider, TooltipProvider } from "@pikoloo/darwin-ui";

import { App, buildAssistRedeemRequest, redeemAssistCodeWithStore } from "../App";
import { isHostControlledWindow, isSendFloatWindow, RootEntry } from "../main";
import {
  formatElapsedDuration,
  HostControlledBar,
  parseHostControlledFromUrl,
} from "./HostControlledBar";
import { DesktopLogin } from "../components/DesktopLogin";
import { DiagnosticBanner } from "../components/DiagnosticBanner";
import { LanPairAddDialog } from "../components/LanPairAddDialog";
import { LanPairConfirmDialog } from "../components/LanPairConfirmDialog";
import { SettingsDialog } from "../components/SettingsDialog";
import {
  canConfirmMacControlled,
  canEnableMacViewOnly,
  getMacAccessibilityPermissionTitle,
  hasMissingMacPermissions,
  MacPermissionModal,
} from "../components/MacPermissionModal";
import {
  assistRedeem,
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  desktopPrefsUpdate,
  EXISTING_TAURI_COMMANDS,
  HOST_TOOL_CONSENT_OPTIONS,
  isTauriRuntime,
  MAC_PERMISSION_TAURI_COMMANDS,
  PREVIEW_CONTROLLER_SPKI_SHA256,
  resetBrowserPreviewState,
  respondLanPair,
  V3_TAURI_COMMANDS,
  type DesktopBridge,
  type EngineEventHandlers,
} from "../lib/tauriBridge";
import {
  FULL_CONTROL_PERMISSION,
  TOOL_PERMISSION_ALL,
  TOOL_PERMISSION_NONE,
  VIEW_ONLY_PERMISSION,
  type HostCapabilities,
  type HostDegradationCode,
  type HostRuntimeStatus,
  type NativeSessionDescriptor,
  type PairedEngineClient,
  type SessionGrant,
  type SessionRequest,
  type ToolPermission,
  type TrustedHostRecord,
} from "../types";
import { AppShell } from "./AppShell";
import { DesktopScene } from "./DesktopScene";
import {
  AUTH_POLICY_OPTIONS,
  buildQrSvgPath,
  degradationInfo,
  DesktopUiContext,
  formatSixDigitCode,
  HostDegradationBanner,
  HostDiagnosticsPanel,
  PERMISSION_META,
  PERMISSION_ORDER,
  selectHostControlledSummary,
  TccPermissionsCard,
  type DesktopUiContextValue,
} from "./OsIcon";
import SendFloatDefault, {
  evaluateSendFloatDropGate,
  SendFloat,
  submitSendFloatDrop,
} from "./SendFloat";
import { createDesktopStore } from "./store";
import type { AppNavActions, MockDevice } from "./types";
import {
  ConnectionOverlays,
  createDefaultLanPairToolConsent,
  StartAssistPage,
  submitLanPairDecisionAction,
  toggleLanPairToolConsent,
} from "./pages/AssistConnectPages";
import { DeviceDetailPage } from "./pages/DevicePages";
import {
  RemoteSessionPage,
  shouldRenderWebViewSessionPreview,
} from "./pages/SessionToolsPages";
import {
  LoginAccountPage,
  resolveTrustedClientToolConsent,
  saveControllerToolConsentAction,
  SettingsPage,
  toggleTrustedClientToolConsent,
} from "./pages/SettingsAuthMobilePages";

// Static raw source snapshots evaluated by Vite/Vitest without needing @types/node.
const PRODUCTION_DESKTOP_SOURCES = import.meta.glob<string>(
  ["../**/*.ts", "../**/*.tsx", "!../**/*.test.ts", "!../**/*.test.tsx"],
  { query: "?raw", import: "default", eager: true }
);

const MOCK_DATA_CANDIDATES = import.meta.glob<string>(["./mockData.*"], {
  query: "?raw",
  import: "default",
  eager: true,
});

const TAURI_RUST_LIB_SOURCES = import.meta.glob<string>(["../../src-tauri/src/lib.rs"], {
  query: "?raw",
  import: "default",
  eager: true,
});

// ---------------------------------------------------------------------------
// Deterministic PRNG & Test Helpers
// ---------------------------------------------------------------------------

function createXorShift32(seed: number): () => number {
  let state = seed >>> 0 || 0x12345678;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function setTauriWindowMock(enabled: boolean, search = "") {
  const g = globalThis as Record<string, unknown>;
  if (enabled) {
    g.window = {
      __TAURI_INTERNALS__: {},
      location: { search },
      localStorage: {
        getItem: () => null,
        setItem: () => {},
        removeItem: () => {},
      },
      addEventListener: () => {},
      removeEventListener: () => {},
      matchMedia: () => ({
        matches: false,
        media: "",
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
    };
  } else {
    delete g.window;
  }
}

function makeHostCaps(overrides: Partial<HostCapabilities> = {}): HostCapabilities {
  return {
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
    gpu_adapter: "NVIDIA RTX 4080",
    tools: {
      bus_tls_h2: true,
      terminal: true,
      port_mapping: true,
      clipboard_text: true,
      clipboard_files: true,
      file_transfer: true,
      drag_drop: true,
      host_send_float: true,
    },
    ...overrides,
  };
}

function makeHostStatus(overrides: Partial<HostRuntimeStatus> = {}): HostRuntimeStatus {
  return {
    contract_version: 1,
    support_level: "full_host",
    allow_remote: true,
    engine_installed: true,
    engine_running: true,
    view_only_enforced: false,
    active_sessions: 0,
    host_spki_sha256: "spki-11223344556677889900aabbccddeeff0011223344556677889900aabbccdd",
    degradation: null,
    missing_permissions: [],
    capabilities: makeHostCaps(),
    summary: "本机被控服务运行中",
    updated_at: "2026-12-27T00:00:00.000Z",
    ...overrides,
  };
}

function makeDescriptor(
  sessionId: string,
  targetDeviceId = "workstation"
): NativeSessionDescriptor {
  return {
    session_id: sessionId,
    target_device_id: targetDeviceId,
    quality: "original",
    backend: "windows_d3d11_hardware",
    view_only: false,
    virtual_display: false,
  };
}

function makeRequest(targetDeviceId = "workstation", viewOnly = false): SessionRequest {
  return {
    target_device_id: targetDeviceId,
    quality: "original",
    view_only: viewOnly,
    virtual_display: false,
    client_width: 1920,
    client_height: 1080,
    client_fps: 60,
  };
}

function makeGrant(overrides: Partial<SessionGrant> = {}): SessionGrant {
  return {
    session_id: "sess-reg-1",
    target_device_id: "workstation",
    token: "grant-reg-token",
    expires_at: "2027-01-01T00:00:00.000Z",
    candidates: [],
    controller_spki_sha256: "spki-controller",
    allowed_permissions: {
      view: true,
      input: true,
      tools: { ...TOOL_PERMISSION_ALL },
    },
    revoked: false,
    ...overrides,
  };
}

function makeDevice(overrides: Partial<MockDevice> = {}): MockDevice {
  return {
    id: "workstation",
    name: "主力工作站",
    os: "windows",
    category: "computer",
    online: true,
    ip: "192.168.1.88",
    deviceCode: "641 730 578",
    resolution: "3840 × 2160 · 120Hz",
    systemVersion: "Windows 11 24H2",
    lastSeen: "在线",
    quality: "原画",
    ...overrides,
  };
}

function makeNav(overrides: Partial<AppNavActions> = {}): AppNavActions {
  const device = makeDevice();
  return {
    prefs: {
      allowRemote: true,
      allowAssist: true,
      allowAccount: true,
      allowFiles: false,
      verification: "临时验证码",
      code: "",
      customCode: "",
      autoStart: false,
      awake: true,
      update: true,
      wake: true,
      dragFile: true,
      detect: false,
      receivePath: "~/Downloads/LinkPulse",
      closeAction: "后台运行",
      proxy: "不使用代理",
      host: "127.0.0.1",
      port: "",
      server: DEFAULT_SERVER_URL,
      shortcuts: [],
      localKeys: [],
      winKey: "Command",
      altKey: "Option",
      lock: "",
    },
    configure: vi.fn(),
    updateDevice: vi.fn(),
    account: "",
    setAccount: vi.fn(),
    incoming: null,
    setIncoming: vi.fn(),
    target: () => device,
    assist: vi.fn(),
    connected: vi.fn(),
    rules: {},
    setRules: vi.fn(),
    route: { kind: "device", deviceId: device.id },
    navigate: vi.fn(),
    devices: [device],
    favorites: [],
    recentAssistIds: [],
    theme: "light",
    setTheme: vi.fn(),
    openOverlay: vi.fn(),
    closeOverlay: vi.fn(),
    overlay: null,
    startConnectDevice: vi.fn(),
    addFavorite: vi.fn(),
    removeFavorite: vi.fn(),
    clearRecentAssist: vi.fn(),
    removeRecentAssist: vi.fn(),
    ...overrides,
  };
}

function makeUiContext(overrides: Partial<DesktopUiContextValue> = {}): DesktopUiContextValue {
  const pairedClients: PairedEngineClient[] = [
    {
      uuid: "client-mac-1",
      name: "MacBook Pro",
      permission: { ...FULL_CONTROL_PERMISSION },
      always_use_virtual_display: true,
      connected: true,
      spki_sha256: "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      paired_at: "2026-12-27T00:00:00.000Z",
    },
    {
      uuid: "client-ipad-1",
      name: "iPad Pro",
      permission: { ...VIEW_ONLY_PERMISSION },
      always_use_virtual_display: false,
      connected: false,
      spki_sha256: "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      paired_at: "2026-12-27T00:00:00.000Z",
    },
  ];
  const trustedHosts: TrustedHostRecord[] = [
    {
      device_id: "workstation",
      name: "主力工作站",
      os: "windows",
      spki_sha256: "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      origin: "lan_otp_qr",
      last_known_addr: "192.168.1.88",
      stream_http_port: 48189,
      stream_https_port: 48184,
      lan_ctrl_port: 48191,
      trusted_at: "2026-12-27T00:00:00.000Z",
    },
  ];

  return {
    rawDevices: [],
    getRawDevice: () => undefined,
    preferVirtualDisplay: false,
    setPreferVirtualDisplay: vi.fn(),
    hostStatusState: makeHostStatus(),
    authPolicyState: "lan_local_trust",
    qualityPresetState: "original",
    trustedClientsState: pairedClients,
    trustedHostsState: trustedHosts,
    favoritesState: [],
    remarksState: {},
    assistIdentityState: {
      device_id: "local-host",
      nine_digit_code: "641730578",
      spki_sha256: "spki-11223344556677889900aabbccddeeff0011223344556677889900aabbccdd",
      allow_assist: true,
      code_mode: "temporary",
    },
    assistTicketState: null,
    desktopPrefsState: null,
    clientLockState: { enabled: false, locked: false, algorithm: "none", updated_at: null },
    lanPairModal: { open: false, tab: "share" },
    openLanPairModal: vi.fn(),
    closeLanPairModal: vi.fn(),
    lanPairIncomingHidden: false,
    setLanPairIncomingHidden: vi.fn(),
    refreshDevicesList: vi.fn(async () => {}),
    refreshTrustedLists: vi.fn(async () => {}),
    recheckHostStatus: vi.fn(async () => makeHostStatus()),
    toggleAllowRemote: vi.fn(async () => {}),
    selectQualityPreset: vi.fn(async () => {}),
    selectAuthPolicy: vi.fn(async () => {}),
    updateServerUrl: vi.fn(async () => {}),
    syncAuthAndHydrate: vi.fn(async () => {}),
    wakeDevice: vi.fn(async () => ({
      target_device_id: "workstation",
      relayed_agents: 0,
      message: "sent",
    })),
    saveDeviceRemark: vi.fn(async () => {}),
    clearDeviceRemark: vi.fn(async () => {}),
    addPartnerFavorite: vi.fn(async () => {}),
    removePartnerFavorite: vi.fn(async () => {}),
    updateTrustedClientPerm: vi.fn(async () => {}),
    revokeTrustedClient: vi.fn(async () => {}),
    removeTrustedHostRecord: vi.fn(async () => {}),
    disconnectActiveHostSession: vi.fn(async () => {}),
    openHostPermissionSettings: vi.fn(async () => {}),
    updateAssistConfig: vi.fn(async () => {}),
    createAssistCodeTicket: vi.fn(async () => ({
      assist_id: "assist-1",
      device_id: "local-host",
      nine_digit_code: "641730578",
      temp_code: "AB12CD",
      expires_at: "2027-01-01T00:00:00.000Z",
      allowed_permissions: {
        view: true,
        input: false,
        tools: {
          clipboard_read: false,
          clipboard_write: false,
          file_upload: false,
          file_download: false,
          terminal: false,
          port_mapping: false,
        },
      },
      max_duration_secs: 1800,
    })),
    revokeAssistCodeTicket: vi.fn(async () => {}),
    redeemAssistCode: vi.fn(async () => ({
      assist_id: "assist-1",
      target_device_id: "workstation",
      grant: makeGrant(),
    })),
    updateDesktopPrefs: vi.fn(async () => {}),
    setClientLockPassword: vi.fn(async () => {}),
    verifyClientLockPassword: vi.fn(async () => true),
    clearClientLockPassword: vi.fn(async () => {}),
    lockClientNow: vi.fn(async () => {}),
    connectToDevice: vi.fn(async () => {}),
    retryLastConnection: vi.fn(async () => {}),
    sendCtrlAltDel: vi.fn(async () => {}),
    ...overrides,
  };
}

function createMockBridge(overrides: Partial<DesktopBridge> = {}) {
  let capturedHandlers: EngineEventHandlers | null = null;
  const unlistenSpy = vi.fn();

  const bridge: DesktopBridge = {
    isTauriRuntime: vi.fn(() => true),
    fetchAuthState: vi.fn(async () => ({
      authenticated: false,
      server_url: DEFAULT_SERVER_URL,
      user: null,
      connection_state: "disconnected" as const,
    })),
    saveServerUrl: vi.fn(),
    loginAccount: vi.fn(),
    registerAccount: vi.fn(),
    logoutAccount: vi.fn(),
    createQrLogin: vi.fn(),
    pollQrLogin: vi.fn(),
    confirmQrLogin: vi.fn(),
    fetchDevices: vi.fn(async () => []),
    refreshDevices: vi.fn(async () => []),
    fetchLocalHostState: vi.fn(async () => ({ ...DEFAULT_LOCAL_HOST })),
    updateAllowRemote: vi.fn(),
    fetchHostStatus: vi.fn(async () => makeHostStatus()),
    recheckHost: vi.fn(),
    listTrustedClients: vi.fn(async () => []),
    updateClientPermission: vi.fn(),
    revokeClient: vi.fn(),
    disconnectHostSession: vi.fn(),
    sendHostSas: vi.fn(async () => {}),
    openPermissionSettings: vi.fn(),
    fetchAuthPolicy: vi.fn(async () => "lan_local_trust" as const),
    updateAuthPolicy: vi.fn(),
    listTrustedHosts: vi.fn(async () => []),
    removeTrustedHost: vi.fn(),
    createLanPairCode: vi.fn(),
    redeemLanPairCode: vi.fn(),
    respondLanPair: vi.fn(async () => {}),
    fetchQualityPreset: vi.fn(async () => "original" as const),
    updateQualityPreset: vi.fn(),
    getActiveSession: vi.fn(async () => null),
    startRemoteSession: vi.fn(async (req: SessionRequest) =>
      makeDescriptor(`sess-${req.target_device_id}`, req.target_device_id)
    ),
    stopRemoteSession: vi.fn(async () => {}),
    sendWakeOnLan: vi.fn(),
    terminalOpen: vi.fn(),
    terminalWrite: vi.fn(),
    terminalResize: vi.fn(),
    terminalClose: vi.fn(),
    portForwardList: vi.fn(async () => []),
    portForwardUpsert: vi.fn(),
    portForwardRemove: vi.fn(),
    clipboardGetState: vi.fn(),
    clipboardSyncText: vi.fn(),
    clipboardOfferFiles: vi.fn(),
    clipboardRequestFiles: vi.fn(),
    fileTransferListDir: vi.fn(async () => []),
    fileTransferListQueue: vi.fn(async () => []),
    fileTransferStart: vi.fn(),
    fileTransferPause: vi.fn(),
    fileTransferResume: vi.fn(),
    fileTransferCancel: vi.fn(),
    assistGetIdentity: vi.fn(),
    assistSetConfig: vi.fn(),
    assistCreateTicket: vi.fn(),
    assistRedeem: vi.fn(),
    assistRevokeTicket: vi.fn(),
    favoriteList: vi.fn(async () => []),
    favoriteAdd: vi.fn(),
    favoriteRemove: vi.fn(),
    deviceRemarkList: vi.fn(async () => ({})),
    deviceRemarkSet: vi.fn(),
    deviceRemarkRemove: vi.fn(),
    desktopPrefsGet: vi.fn(),
    desktopPrefsUpdate: vi.fn(),
    clientLockStatus: vi.fn(async () => ({
      enabled: false,
      locked: false,
      algorithm: "none" as const,
    })),
    clientLockSetPassword: vi.fn(),
    clientLockVerify: vi.fn(),
    clientLockClear: vi.fn(),
    clientLockNow: vi.fn(),
    subscribeEngineEvents: vi.fn(async (handlers: EngineEventHandlers) => {
      capturedHandlers = handlers;
      return unlistenSpy;
    }),
    ...overrides,
  };

  return {
    bridge,
    unlistenSpy,
    getHandlers: () => {
      if (!capturedHandlers) throw new Error("subscribeEngineEvents was not invoked");
      return capturedHandlers;
    },
  };
}

function renderWithProviders(
  element: ReactElement,
  uiCtx: DesktopUiContextValue = makeUiContext()
): string {
  return renderToStaticMarkup(
    createElement(
      OverlayProvider,
      null,
      createElement(
        TooltipProvider,
        null,
        createElement(
          AlertProvider,
          null,
          createElement(
            ToastProvider,
            null,
            createElement(DesktopUiContext.Provider, { value: uiCtx }, element)
          )
        )
      )
    )
  );
}

afterEach(() => {
  invokeMock.mockReset();
  listenMock.mockReset();
  showToastMock.mockReset();
  onDragDropMock.mockClear();
  setTauriWindowMock(false);
  resetBrowserPreviewState();
});

// ===========================================================================
// 1. Static Source Guard Tests (Zero-Mock Audit & 33+37 Tauri Command Coverage)
// ===========================================================================

describe("Static source guard: zero-mock deletion & 33 existing + 37 v3 Tauri IPC coverage", () => {
  it("confirms apps/desktop/src/ui/mockData.ts is deleted and zero legacy mock symbols remain in production src", () => {
    expect(Object.keys(MOCK_DATA_CANDIDATES)).toHaveLength(0);

    const sourceEntries = Object.entries(PRODUCTION_DESKTOP_SOURCES);
    expect(sourceEntries.length).toBeGreaterThan(15);

    const forbiddenSymbols = [
      ["INITIAL", "MOCK", "DEVICES"].join("_"),
      ["PARTNER", "CODE"].join("_"),
      ["LOCAL", "MOCK", "FILES"].join("_"),
      ["mock", "Data"].join(""),
    ];

    const violations: string[] = [];
    for (const [filePath, content] of sourceEntries) {
      if (filePath.toLowerCase().includes(["mock", "data"].join(""))) {
        violations.push(`forbidden file present: ${filePath}`);
      }
      for (const token of forbiddenSymbols) {
        if (content.includes(token)) {
          violations.push(`${filePath} references forbidden legacy token "${token}"`);
        }
      }
    }

    expect(violations).toEqual([]);
  });

  it("verifies 100% 1:1 coverage of all 34 existing + 3 macOS permission + 37 v3 = 74 Tauri commands across lib.rs, tauriBridge.ts, and SendFloat.tsx", () => {
    const rustLibSource = Object.values(TAURI_RUST_LIB_SOURCES)[0];
    expect(rustLibSource).toBeTruthy();

    const handlerMatch = rustLibSource.match(
      /invoke_handler\(tauri::generate_handler!\[([\s\S]*?)\]\)/
    );
    expect(handlerMatch).not.toBeNull();

    const registeredRaw = (handlerMatch?.[1] ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("//"));

    const rustNonBusiness = registeredRaw.filter(
      (entry) => !entry.startsWith("business_commands::")
    );
    const rustMacPerm = rustNonBusiness.filter((cmd) =>
      (MAC_PERMISSION_TAURI_COMMANDS as readonly string[]).includes(cmd)
    );
    const rustExisting = rustNonBusiness.filter(
      (cmd) => !(MAC_PERMISSION_TAURI_COMMANDS as readonly string[]).includes(cmd)
    );
    const rustV3 = registeredRaw
      .filter((entry) => entry.startsWith("business_commands::"))
      .map((entry) => entry.replace(/^business_commands::/, ""));

    expect(rustExisting).toHaveLength(34);
    expect(rustMacPerm).toHaveLength(3);
    expect(rustV3).toHaveLength(37);
    expect(rustExisting.length + rustMacPerm.length + rustV3.length).toBe(74);

    const bridgeSource = PRODUCTION_DESKTOP_SOURCES["../lib/tauriBridge.ts"];
    const sendFloatSource = PRODUCTION_DESKTOP_SOURCES["./SendFloat.tsx"];
    expect(bridgeSource).toBeTruthy();
    expect(sendFloatSource).toBeTruthy();

    // All 34 existing commands must exist in EXISTING_TAURI_COMMANDS and be invoked in tauriBridge.ts.
    expect(EXISTING_TAURI_COMMANDS).toHaveLength(34);
    for (const cmd of rustExisting) {
      expect(EXISTING_TAURI_COMMANDS).toContain(cmd);
      expect(bridgeSource).toContain(`"${cmd}"`);
      expect(bridgeSource).toMatch(new RegExp(`invokeTauriCommand(?:<[^()]+>)?\\(\\s*"${cmd}"`));
    }

    // All 3 macOS-only permission commands must be bridged in tauriBridge.ts.
    expect(MAC_PERMISSION_TAURI_COMMANDS).toHaveLength(3);
    for (const cmd of rustMacPerm) {
      expect(MAC_PERMISSION_TAURI_COMMANDS).toContain(cmd);
      expect(bridgeSource).toContain(`"${cmd}"`);
      expect(bridgeSource).toMatch(new RegExp(`invokeTauriCommand(?:<[^()]+>)?\\(\\s*"${cmd}"`));
    }

    // All 35 core v3 commands must exist in V3_TAURI_COMMANDS and be invoked in tauriBridge.ts;
    // the 2 host-side floating window commands (`send_float_*`) are directly wired in SendFloat.tsx.
    const sendFloatV3Commands = ["send_float_set_visible", "send_float_enqueue_drop"] as const;
    const coreV3Rust = rustV3.filter(
      (cmd) => !(sendFloatV3Commands as readonly string[]).includes(cmd)
    );
    expect(coreV3Rust).toHaveLength(35);
    expect(V3_TAURI_COMMANDS).toHaveLength(35);

    for (const cmd of coreV3Rust) {
      expect(V3_TAURI_COMMANDS).toContain(cmd);
      expect(bridgeSource).toContain(`"${cmd}"`);
      expect(bridgeSource).toMatch(new RegExp(`invokeTauriCommand(?:<[^()]+>)?\\(\\s*"${cmd}"`));
    }

    for (const cmd of sendFloatV3Commands) {
      expect(rustV3).toContain(cmd);
      expect(sendFloatSource).toContain(`"${cmd}"`);
    }

    // Total unique commands bridged across tauriBridge.ts (34 + 3 + 35) + SendFloat.tsx (2) == 74.
    const allFrontendCommands = new Set<string>([
      ...EXISTING_TAURI_COMMANDS,
      ...MAC_PERMISSION_TAURI_COMMANDS,
      ...V3_TAURI_COMMANDS,
      ...sendFloatV3Commands,
    ]);
    expect(allFrontendCommands.size).toBe(74);
    for (const cmd of [...rustExisting, ...rustMacPerm, ...rustV3]) {
      expect(allFrontendCommands.has(cmd)).toBe(true);
    }
  });
});

// ===========================================================================
// 2. Runtime Store 100x Stress & Lifecycle Convergence Tests
// ===========================================================================

describe("DesktopStore 100x stress: startConnection, cancelConnection, out-of-order & stale attempt_id", () => {
  it("converges 100% cleanly across 100 consecutive connect/cancel/out-of-order/stale-attempt cycles", async () => {
    const nextRand = createXorShift32(0x20261227);
    const pendingDeferreds: Array<{
      attemptId: string;
      sessionId: string;
      targetId: string;
      deferred: ReturnType<typeof createDeferred<NativeSessionDescriptor>>;
    }> = [];

    const stopSpy = vi.fn(async () => {});
    const startSpy = vi.fn((req: SessionRequest) => {
      const deferred = createDeferred<NativeSessionDescriptor>();
      const idx = pendingDeferreds.length;
      pendingDeferreds.push({
        attemptId: `att-${idx}`,
        sessionId: `sess-${idx}`,
        targetId: req.target_device_id,
        deferred,
      });
      return deferred.promise;
    });

    const { bridge, getHandlers, unlistenSpy } = createMockBridge({
      startRemoteSession: startSpy,
      stopRemoteSession: stopSpy,
    });

    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const retiredAttempts: Array<{ attemptId: string; sessionId: string; targetId: string }> = [];
    let cancelledCount = 0;
    let presentedCount = 0;

    for (let i = 0; i < 100; i += 1) {
      const targetId = i % 2 === 0 ? "workstation" : "studio-mac";
      const attemptId = `stress-att-${i}`;
      const sessionId = `stress-sess-${i}`;
      const mode = nextRand() % 4; // 0: mid-flight cancel + late resolve, 1: mid-flight cancel + late reject, 2: full connect + first_frame + disconnect, 3: out-of-order & duplicate storm

      const startPromise = store.startConnection(makeRequest(targetId, i % 3 === 0), {
        attemptId,
      });
      // Allow any preliminary stopRemoteSession microtask to flush so startRemoteSession is invoked.
      await Promise.resolve();
      await Promise.resolve();

      expect(store.getSnapshot().connection?.overlayVisible).toBe(true);
      expect(store.getSnapshot().connection?.firstFramePresented).toBe(false);

      // Blast stale events from an older retired attempt (with higher seq=999!) before proceeding.
      if (retiredAttempts.length > 0) {
        const stale = retiredAttempts[nextRand() % retiredAttempts.length];
        expect(
          store.handleSessionStatus({
            attempt_id: stale.attemptId,
            session_id: stale.sessionId,
            seq: 999,
            target_device_id: stale.targetId,
            phase: "first_frame_presented",
            message: "旧 attempt 迟到高序号首帧事件",
          })
        ).toEqual({ accepted: false, reason: "stale_attempt" });
        expect(
          store.handleSessionEnded({
            attempt_id: stale.attemptId,
            session_id: stale.sessionId,
            seq: 1000,
            target_device_id: stale.targetId,
            reason: "旧 attempt 迟到结束事件",
          })
        ).toEqual({ accepted: false, reason: "stale_attempt" });
        // Active attempt MUST remain intact and overlay must stay open.
        expect(store.getSnapshot().connection?.backendAttemptId).toBe(attemptId);
        expect(store.getSnapshot().connection?.overlayVisible).toBe(true);
      }

      const activeDeferred = pendingDeferreds[pendingDeferreds.length - 1];

      // Emit initial status seq=1.
      expect(
        store.handleSessionStatus({
          attempt_id: attemptId,
          session_id: sessionId,
          seq: 1,
          target_device_id: targetId,
          phase: "connecting",
          message: `cycle ${i} connecting`,
        })
      ).toEqual({ accepted: true });

      if (mode === 0 || mode === 1) {
        await store.cancelConnection();
        expect(store.getSnapshot().connection).toBeNull();
        expect(store.getSnapshot().activeSession).toBeNull();

        // Late resolution or late rejection after cancel MUST NOT pollute state.
        if (mode === 0) {
          activeDeferred.deferred.resolve(makeDescriptor(sessionId, targetId));
        } else {
          activeDeferred.deferred.reject(new Error(`cancelled-cycle-${i}`));
        }
        expect(await startPromise).toBeNull();
        expect(store.getSnapshot().connection).toBeNull();
        expect(store.getSnapshot().activeSession).toBeNull();
        expect(store.getSnapshot().lastError).toBeNull();
        cancelledCount += 1;
      } else {
        // Complete handshake, verify out-of-order/duplicate rejection and first_frame_presented overlay close.
        activeDeferred.deferred.resolve(makeDescriptor(sessionId, targetId));
        const desc = await startPromise;
        expect(desc?.session_id).toBe(sessionId);
        expect(store.getSnapshot().activeSession?.session_id).toBe(sessionId);
        expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

        // Jump to seq=4 first_frame_presented -> closes connecting overlay.
        handlers.onSessionStatus?.({
          attempt_id: attemptId,
          session_id: sessionId,
          seq: 4,
          target_device_id: targetId,
          phase: "first_frame_presented",
          message: "首帧画面已呈现",
        });
        expect(store.getSnapshot().connection?.firstFramePresented).toBe(true);
        expect(store.getSnapshot().connection?.overlayVisible).toBe(false);
        expect(store.getSnapshot().connection?.stage).toBe("presented");

        // Delayed lower seq=2 and duplicate seq=4 MUST be rejected and NEVER reopen overlay.
        expect(
          store.handleSessionStatus({
            attempt_id: attemptId,
            session_id: sessionId,
            seq: 2,
            target_device_id: targetId,
            phase: "launching",
            message: "乱序延迟消息",
          })
        ).toEqual({ accepted: false, reason: "out_of_order_seq" });
        expect(
          store.handleSessionStatus({
            attempt_id: attemptId,
            session_id: sessionId,
            seq: 4,
            target_device_id: targetId,
            phase: "streaming",
            message: "重复序号消息",
          })
        ).toEqual({ accepted: false, reason: "duplicate_seq" });
        expect(store.getSnapshot().connection?.overlayVisible).toBe(false);

        // Clean end of session.
        expect(
          store.handleSessionEnded({
            attempt_id: attemptId,
            session_id: sessionId,
            seq: 5,
            target_device_id: targetId,
            reason: "已断开远程会话",
          })
        ).toEqual({ accepted: true });
        expect(store.getSnapshot().activeSession).toBeNull();
        expect(store.getSnapshot().connection?.stage).toBe("ended");
        expect(store.getSnapshot().connection?.overlayVisible).toBe(false);
        presentedCount += 1;
      }

      retiredAttempts.push({ attemptId, sessionId, targetId });
    }

    expect(cancelledCount + presentedCount).toBe(100);
    expect(cancelledCount).toBeGreaterThan(25);
    expect(presentedCount).toBeGreaterThan(25);

    // Final cancel guarantees 100% clean resting state and listener release.
    await store.cancelConnection();
    const finalSnap = store.getSnapshot();
    expect(finalSnap.activeSession).toBeNull();
    expect(finalSnap.activeGrant).toBeNull();
    expect(finalSnap.connection).toBeNull();
    expect(finalSnap.lastError).toBeNull();

    store.dispose();
    expect(unlistenSpy).toHaveBeenCalledTimes(1);
  });

  it("closes connecting overlay immediately upon first_frame_presented and keeps it closed", async () => {
    const { bridge, getHandlers } = createMockBridge();
    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const p = store.startConnection(makeRequest("workstation"), { attemptId: "att-ff" });
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);
    await p;
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

    handlers.onSessionStatus?.({
      attempt_id: "att-ff",
      session_id: "sess-workstation",
      seq: 2,
      target_device_id: "workstation",
      phase: "first_frame_presented",
      message: "首帧已渲染",
    });

    const snap = store.getSnapshot();
    expect(snap.connection?.firstFramePresented).toBe(true);
    expect(snap.connection?.overlayVisible).toBe(false);
    expect(snap.connection?.stage).toBe("presented");

    store.dispose();
  });
});

// ===========================================================================
// 3. Tauri Runtime Native GPU Window Red-Line Guard Tests
// ===========================================================================

describe("Tauri runtime red-line: clicking connect never navigates into WebView static DesktopScene", () => {
  it("disables WebView session preview and interactive DesktopScene when __TAURI_INTERNALS__ is present", () => {
    setTauriWindowMock(true);
    expect(isTauriRuntime()).toBe(true);
    expect(shouldRenderWebViewSessionPreview(true)).toBe(false);
    expect(shouldRenderWebViewSessionPreview(false)).toBe(true);

    // Even if forced with interactive + session props, DesktopScene MUST NOT render interactive Finder in Tauri.
    const sceneHtml = renderToStaticMarkup(
      createElement(DesktopScene, { os: "macos", interactive: true, session: true })
    );
    expect(sceneHtml).toContain('aria-hidden="true"');
    expect(sceneHtml).not.toContain("finder-panel");

    // RemoteSessionPage in Tauri runtime refuses WebView DesktopScene and surfaces native GPU status card.
    const { bridge } = createMockBridge();
    const store = createDesktopStore({ bridge });
    const sessionHtml = renderWithProviders(
      createElement(RemoteSessionPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "session", deviceId: "workstation" } }),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: makeGrant(),
      })
    );
    expect(sessionHtml).toContain('data-testid="native-session-summary"');
    expect(sessionHtml).toContain("原生会话控制摘要");
    expect(sessionHtml).not.toContain("finder-panel");
  });

  it("blocks ?page=session deep-link in Tauri runtime and keeps App + DeviceDetailPage off WebView session route", () => {
    setTauriWindowMock(true, "?page=session&device=workstation");
    expect(isTauriRuntime()).toBe(true);

    // Booting App with ?page=session in Tauri runtime MUST redirect away from WebView DesktopScene.
    const appHtml = renderToStaticMarkup(createElement(App));
    expect(appHtml).toContain("我的设备");
    expect(appHtml).not.toContain("finder-panel");

    // App.tsx source guards both `connected()` and `navigate()` against entering WebView session in Tauri runtime.
    const appSource = PRODUCTION_DESKTOP_SOURCES["../App.tsx"];
    expect(appSource).toContain('if (next.kind === "session" && isTauriRuntime())');
    expect(appSource).toContain("if (!isTauriRuntime()) {");
    expect(appSource).toContain('if (route.kind === "session" && !isTauriRuntime())');

    // DeviceDetailPage wires primary connect button directly to ui.connectToDevice (never nav.navigate("session")).
    const devicePagesSource = PRODUCTION_DESKTOP_SOURCES["./pages/DevicePages.tsx"];
    expect(devicePagesSource).toContain("ui.connectToDevice(d.id, { viewOnly: false })");
    expect(devicePagesSource).toContain("ui.connectToDevice(d.id, { viewOnly: true })");
    expect(devicePagesSource).not.toContain('kind: "session"');

    const detailHtml = renderWithProviders(
      createElement(DeviceDetailPage, {
        device: makeDevice(),
        nav: makeNav(),
      }),
      makeUiContext({
        rawDevices: [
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
            candidates: [{ type: "lan_ipv4", addr: "192.168.1.88:48189", priority: 100 }],
            allow_remote: true,
            is_self: false,
            is_trusted: true,
            trust_origin: "lan_otp_qr",
          },
        ],
        getRawDevice: (id) =>
          id === "workstation"
            ? {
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
                candidates: [{ type: "lan_ipv4", addr: "192.168.1.88:48189", priority: 100 }],
                allow_remote: true,
                is_self: false,
                is_trusted: true,
                trust_origin: "lan_otp_qr",
              }
            : undefined,
      })
    );
    expect(detailHtml).toContain("进入桌面");
    expect(detailHtml).toContain("观看模式");
  });
});

// ===========================================================================
// 4. All 6 Restored Admin Surface Components + SendFloat.tsx Exports & Renders
// ===========================================================================

describe("6 restored admin surfaces & SendFloat.tsx exports and render contracts", () => {
  it("① Host degradation diagnostics: covers all 16 HostDegradationCode values and renders banner + panel", () => {
    const all16Codes: HostDegradationCode[] = [
      "unsupported_hardware_or_os",
      "permission_screen_recording",
      "permission_accessibility",
      "sck_monthly_recheck_required",
      "audio_capture_degraded",
      "screen_locked",
      "no_active_display",
      "service_not_installed",
      "service_unavailable",
      "engine_missing",
      "engine_not_running",
      "virtual_display_driver_missing",
      "firewall_blocked",
      "codec_fallback_hevc",
      "engine_upgrade_required",
      "engine_isolated_after_revoke_failure",
    ];
    for (const code of all16Codes) {
      const info = degradationInfo(code);
      expect(info, `missing degradationInfo for ${code}`).not.toBeNull();
      expect(info?.title.length).toBeGreaterThan(0);
      expect(info?.message.length).toBeGreaterThan(0);
    }

    const isolatedUi = makeUiContext({
      hostStatusState: makeHostStatus({
        engine_running: false,
        degradation: "engine_isolated_after_revoke_failure",
      }),
    });
    const bannerHtml = renderWithProviders(
      createElement(HostDegradationBanner, { onOpenSecuritySettings: vi.fn() }),
      isolatedUi
    );
    expect(bannerHtml).toContain("撤权安全隔离已触发");
    expect(bannerHtml).toContain("重新检测");

    const panelHtml = renderWithProviders(createElement(HostDiagnosticsPanel), isolatedUi);
    expect(panelHtml).toContain("撤权安全隔离已触发");
    expect(panelHtml).toContain("48189");
    expect(typeof DiagnosticBanner).toBe("function");
  });

  it("② macOS TCC 4-permission guide card renders P1 → P0 guidance and all 4 permissions", () => {
    expect(PERMISSION_ORDER).toEqual([
      "screen_recording",
      "accessibility",
      "system_audio",
      "local_network",
    ]);
    for (const kind of PERMISSION_ORDER) {
      expect(PERMISSION_META[kind].label.length).toBeGreaterThan(0);
    }

    const p1Ui = makeUiContext({
      hostStatusState: makeHostStatus({
        support_level: "view_only_host",
        view_only_enforced: true,
        degradation: "permission_accessibility",
        missing_permissions: ["accessibility"],
      }),
    });
    const html = renderWithProviders(createElement(TccPermissionsCard), p1Ui);
    expect(html).toContain("P1 → P0");
    expect(html).toContain("屏幕录制");
    expect(html).toContain("辅助功能");
    expect(html).toContain("系统音频录制");
    expect(html).toContain("本地网络");
    expect(html).toContain("前往开启辅助功能权限");
  });

  it("③ Minimal UU TrustedDevices card renders in SettingsPage(security) while hiding policy/diagnostics/TCC/extra-permission clutter", () => {
    expect(AUTH_POLICY_OPTIONS.map((o) => o.value)).toEqual([
      "lan_local_trust",
      "same_account_preferred",
      "same_account_required",
    ]);

    const securityHtml = renderWithProviders(
      createElement(SettingsPage, {
        nav: makeNav({ route: { kind: "settings", tab: "security" } }),
        initialTab: "security",
      })
    );

    // Clean UU TrustedDevices card (device name + 解除信任 only, zero extra permissions)
    expect(securityHtml).toContain("已信任设备");
    expect(securityHtml).toContain("MacBook Pro");
    expect(securityHtml).toContain("解除信任");
    expect(typeof SettingsDialog).toBe("function");

    // Policy selector (fixed to same_account_preferred), host diagnostics, TCC guide, and :48191 permission clutter stay hidden
    expect(securityHtml).not.toContain('role="radiogroup"');
    expect(securityHtml).not.toContain("远程鉴权策略");
    expect(securityHtml).not.toContain("本机被控运行态诊断");
    expect(securityHtml).not.toContain("系统权限引导");
    expect(securityHtml).not.toContain("主机工具显式授权");
    // macOS permission banner stays hidden on non-macOS hosts
    expect(securityHtml).not.toContain("mac-permission-warning-banner");
  });

  it("③b macOS-only permission banner and UU-style MacPermissionModal render version-accurate macOS 27.3+ labels and states", () => {
    expect(getMacAccessibilityPermissionTitle(27, 3)).toBe("系统与 App 保护覆盖");
    expect(getMacAccessibilityPermissionTitle(28, 0)).toBe("系统与 App 保护覆盖");
    expect(getMacAccessibilityPermissionTitle(27, 0)).toBe("设备控制和数据访问");
    expect(getMacAccessibilityPermissionTitle(26, 2)).toBe("辅助功能");

    const macMissingStatus = {
      is_macos: true,
      host_eligible: true,
      os_major: 27,
      os_minor: 3,
      os_patch: 1,
      accessibility_granted: true,
      screen_recording_granted: false,
      screen_recording_may_need_restart: true,
      running_in_app_bundle: true,
      bundle_id: "io.linkpulse.desktop",
      executable_path: "/Applications/瞬连 LinkPulse.app/Contents/MacOS/linkpulse-desktop",
    };

    expect(hasMissingMacPermissions(macMissingStatus)).toBe(true);
    expect(canConfirmMacControlled(macMissingStatus)).toBe(false);
    expect(hasMissingMacPermissions({ ...macMissingStatus, is_macos: false })).toBe(false);

    // SettingsPage(security) renders the macOS warning bar ONLY when macOS permissions are missing
    const macSecurityHtml = renderWithProviders(
      createElement(SettingsPage, {
        nav: makeNav({ route: { kind: "settings", tab: "security" } }),
        initialTab: "security",
      }),
      makeUiContext({ macPermissionState: macMissingStatus })
    );
    expect(macSecurityHtml).toContain("系统权限未完整配置，无法使用全部远程功能。");
    expect(macSecurityHtml).toContain("立即配置");

    // MacPermissionModal renders native <dialog>, macOS 27.3 title, 已授权 / 去开启, 重启生效, and disabled 允许被控
    const modalHtml = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: macMissingStatus,
        onClose: () => {},
        onAutoRequestMissing: async () => macMissingStatus,
        onRequestPermission: async () => macMissingStatus,
        onRefreshStatus: async () => macMissingStatus,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(modalHtml).toContain("<dialog");
    expect(modalHtml).toContain("系统权限配置");
    expect(modalHtml).toContain("系统与 App 保护覆盖");
    expect(modalHtml).not.toContain("查看教程");
    expect(modalHtml).toContain("已授权");
    expect(modalHtml).toContain("录屏与系统录音");
    expect(modalHtml).toContain("去开启");
    expect(modalHtml).toContain("重启生效");
    expect(modalHtml).toContain("允许被控");

    // macOS 27.3+ with missing accessibility shows the "查看教程" helper link
    const mac273UnauthedHtml = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: { ...macMissingStatus, accessibility_granted: false },
        onClose: () => {},
        onAutoRequestMissing: async () => macMissingStatus,
        onRequestPermission: async () => macMissingStatus,
        onRefreshStatus: async () => macMissingStatus,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(mac273UnauthedHtml).toContain("查看教程");

    // Pre-27.3 macOS hides the 27.3-specific "查看教程" link and shows "辅助功能"
    const mac26Html = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: { ...macMissingStatus, os_major: 26, os_minor: 2, accessibility_granted: false },
        onClose: () => {},
        onAutoRequestMissing: async () => macMissingStatus,
        onRequestPermission: async () => macMissingStatus,
        onRefreshStatus: async () => macMissingStatus,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(mac26Html).toContain("辅助功能");
    expect(mac26Html).not.toContain("查看教程");

    // Non-macOS status renders nothing
    const nonMacHtml = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: { ...macMissingStatus, is_macos: false },
        onClose: () => {},
        onAutoRequestMissing: async () => null,
        onRequestPermission: async () => null,
        onRefreshStatus: async () => null,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(nonMacHtml).toBe("");

    // P1 state (Screen Recording granted, Accessibility missing) supports view-only hosting CTA
    // while keeping full-control confirm (`canConfirmMacControlled`) disabled.
    const macP1Status = {
      ...macMissingStatus,
      screen_recording_granted: true,
      accessibility_granted: false,
      screen_recording_may_need_restart: false,
    };
    expect(canEnableMacViewOnly(macP1Status)).toBe(true);
    expect(canConfirmMacControlled(macP1Status)).toBe(false);
    expect(canEnableMacViewOnly(macMissingStatus)).toBe(false);

    const macP1Html = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: macP1Status,
        enableAllowRemoteOnConfirm: true,
        onClose: () => {},
        onAutoRequestMissing: async () => macP1Status,
        onRequestPermission: async () => macP1Status,
        onRefreshStatus: async () => macP1Status,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(macP1Html).toContain('data-testid="mac-perm-view-only"');
    expect(macP1Html).toContain("仅观看模式开启");

    // When `enableAllowRemoteOnConfirm={false}` (opened from settings while allow_remote is already on),
    // primary CTA reads "完成" and hides the redundant "仅观看模式开启" button.
    const configOnlyHtml = renderWithProviders(
      createElement(MacPermissionModal, {
        open: true,
        status: macP1Status,
        enableAllowRemoteOnConfirm: false,
        onClose: () => {},
        onAutoRequestMissing: async () => macP1Status,
        onRequestPermission: async () => macP1Status,
        onRefreshStatus: async () => macP1Status,
        onConfirmAllowRemote: async () => {},
        onRelaunchApp: async () => {},
      })
    );
    expect(configOnlyHtml).toContain("完成");
    expect(configOnlyHtml).not.toContain("允许被控");
    expect(configOnlyHtml).not.toContain('data-testid="mac-perm-view-only"');

    // Static regression guard: `mac-perm-ax-guide-box` must appear exactly once (never duplicated in footer)
    // and polling useEffect must NOT depend on the `effectiveStatus` object reference.
    const modalSource = PRODUCTION_DESKTOP_SOURCES["../components/MacPermissionModal.tsx"];
    expect(modalSource).toBeTruthy();
    const guideBoxMatches = modalSource.match(/data-testid="mac-perm-ax-guide-box"/g) ?? [];
    expect(guideBoxMatches).toHaveLength(1);
    expect(modalSource).not.toMatch(/\[\s*open\s*,\s*effectiveStatus\s*,\s*onRefreshStatus\s*\]/);
  });

  it("④ LAN QR / 6-digit trust code modal & SAS confirmation overlay render and generate QR SVG", () => {
    const qr = buildQrSvgPath(
      "linkpulse://pair?v=1&id=win-1&host=192.168.1.88&port=48191&code=482910&fp=spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    expect(qr.size).toBeGreaterThan(20);
    expect(qr.path).toContain("M");
    expect(formatSixDigitCode("482910")).toBe("482-910");

    const overlaysHtml = renderWithProviders(
      createElement(ConnectionOverlays, { nav: makeNav() }),
      makeUiContext({ lanPairModal: { open: true, tab: "redeem" } })
    );
    expect(overlaysHtml).toContain("局域网设备配对与信任码");

    const assistHtml = renderWithProviders(
      createElement(StartAssistPage, { nav: makeNav({ route: { kind: "start-assist" } }) })
    );
    expect(assistHtml).toContain("本设备 9 位协助 ID");
    expect(assistHtml).toContain("641 730 578");
    expect(typeof LanPairAddDialog).toBe("function");
    expect(typeof LanPairConfirmDialog).toBe("function");
  });

  it("⑤ Login / Register mode switch exports cleanly and renders account/register/QR surfaces", () => {
    const loginHtml = renderWithProviders(
      createElement(LoginAccountPage, { nav: makeNav({ route: { kind: "login" } }) })
    );
    expect(loginHtml).toContain("账号登录");
    expect(loginHtml).toContain("扫码登录");
    expect(loginHtml).toContain("没有账号？注册账号");
    expect(loginHtml).toContain("仅使用局域网");
    expect(typeof DesktopLogin).toBe("function");

    const authPageSource = PRODUCTION_DESKTOP_SOURCES["./pages/SettingsAuthMobilePages.tsx"];
    expect(authPageSource).toContain("registerAccount(");
    expect(authPageSource).toContain("loginAccount(");
    expect(authPageSource).toContain("logoutAccount(");
    expect(authPageSource).toContain("createQrLogin(");
    expect(authPageSource).toContain("pollQrLogin(");
  });

  it("SendFloat.tsx binds strictly to live hosted peer & directional file_upload grant and disables when unauthorized/revoked (I18)", async () => {
    expect(typeof SendFloat).toBe("function");
    expect(SendFloatDefault).toBe(SendFloat);

    // Authorized live hosted session with explicit peerId + directional file_upload grant.
    const authorizedState = {
      sessionId: "sess-host-1",
      peerId: "peer-workstation-1",
      peerName: "主力工作站",
      activeHostedSession: true,
      fileUploadGranted: true,
      revoked: false,
    };
    const authorizedHtml = renderToStaticMarkup(
      createElement(SendFloat, { peerName: "主力工作站", sessionState: authorizedState })
    );
    expect(authorizedHtml).toContain("发送给 主力工作站");
    expect(authorizedHtml).toContain("拖拽文件到此处直接发送给主控端");
    expect(authorizedHtml).toContain('data-testid="send-float-dropzone"');
    expect(authorizedHtml).toContain(":48191");
    expect(authorizedHtml).toContain("peer-workstation-1");
    expect(authorizedHtml).toContain('aria-label="关闭发送浮窗"');

    // Without directional upload grant (e.g. download-only or default ungranted state), drop target MUST be disabled/hidden.
    const ungrantedHtml = renderToStaticMarkup(createElement(SendFloat, { peerName: "主力工作站" }));
    expect(ungrantedHtml).toContain('data-testid="send-float-disabled"');
    expect(ungrantedHtml).not.toContain('data-testid="send-float-dropzone"');
    expect(ungrantedHtml).not.toContain("拖拽文件到此处直接发送给主控端");

    const downloadOnlyGate = evaluateSendFloatDropGate(
      { ...authorizedState, fileUploadGranted: false },
      makeGrant({
        allowed_permissions: {
          view: true,
          input: true,
          tools: {
            clipboard_read: false,
            clipboard_write: false,
            file_upload: false,
            file_download: true,
            terminal: false,
            port_mapping: false,
          },
        },
      })
    );
    expect(downloadOnlyGate.authorized).toBe(false);
    expect(downloadOnlyGate.reason).toContain("file_upload");

    // Revoked live session MUST disable dropzone and block send_float_enqueue_drop.
    const revokedState = { ...authorizedState, revoked: true };
    const revokedHtml = renderToStaticMarkup(
      createElement(SendFloat, { peerName: "主力工作站", sessionState: revokedState })
    );
    expect(revokedHtml).toContain('data-testid="send-float-disabled"');
    expect(revokedHtml).toContain("已被撤销");
    expect(revokedHtml).not.toContain('data-testid="send-float-dropzone"');

    const revokedGate = evaluateSendFloatDropGate(revokedState);
    await expect(
      submitSendFloatDrop(["C:\\report.pdf"], revokedGate, invokeMock as never)
    ).rejects.toThrow("已被撤销");
    expect(invokeMock).not.toHaveBeenCalled();

    // Authorized drop in Tauri runtime forwards bound peerId to send_float_enqueue_drop.
    setTauriWindowMock(true);
    invokeMock.mockResolvedValueOnce([]);
    const okGate = evaluateSendFloatDropGate(authorizedState);
    await submitSendFloatDrop(["C:\\report.pdf"], okGate, invokeMock as never);
    expect(invokeMock).toHaveBeenCalledWith("send_float_enqueue_drop", {
      paths: ["C:\\report.pdf"],
      peerId: "peer-workstation-1",
    });
  });

  it("mounts <SendFloat /> directly when URL has ?window=send-float and <App /> otherwise (I18)", () => {
    expect(isSendFloatWindow("?window=send-float")).toBe(true);
    expect(isSendFloatWindow("?window=send-float&peer_id=peer-1&file_upload=1")).toBe(true);
    expect(isSendFloatWindow("")).toBe(false);
    expect(isSendFloatWindow("?page=settings")).toBe(false);

    setTauriWindowMock(true, "?window=send-float");
    const sendFloatHtml = renderToStaticMarkup(createElement(RootEntry));
    expect(sendFloatHtml).toContain('data-testid="send-float-root"');
    expect(sendFloatHtml).toContain('aria-label="关闭发送浮窗"');
    expect(sendFloatHtml).not.toContain("我的设备");

    setTauriWindowMock(true, "?page=all-devices");
    const mainAppHtml = renderToStaticMarkup(createElement(RootEntry));
    expect(mainAppHtml).toContain("我的设备");
    expect(mainAppHtml).not.toContain('data-testid="send-float-root"');
  });

  it("keeps AppShell fail-closed locked with warning banner when clientLock.corrupted is true and surfaces backend lock errors (C16)", () => {
    // Even if `locked` were falsely set to false, `corrupted: true` MUST remain fail-closed locked!
    const corruptedHtml = renderWithProviders(
      createElement(AppShell, {
        nav: makeNav(),
        children: createElement("div", { "data-testid": "protected-content" }, "敏感主界面"),
      }),
      makeUiContext({
        clientLockState: {
          enabled: true,
          locked: false,
          corrupted: true,
          algorithm: "argon2id",
          updated_at: null,
        },
      })
    );

    expect(corruptedHtml).toContain('data-testid="client-lock-overlay"');
    expect(corruptedHtml).toContain('data-corrupted="true"');
    expect(corruptedHtml).toContain('data-testid="client-lock-corrupted-banner"');
    expect(corruptedHtml).toContain("本地客户端锁定文件损坏，已按安全策略保持锁定");
    // Background workspace MUST be marked hidden/inert and no password unlock submit bypass rendered.
    expect(corruptedHtml).toContain('aria-hidden="true"');
    expect(corruptedHtml).not.toContain('placeholder="锁定密码"');

    // Backend Rust lock-rejection error in store also engages lockscreen and displays the error cleanly.
    const { bridge } = createMockBridge();
    const lockStore = createDesktopStore({ bridge });
    lockStore.reportClientLockRejection(
      "客户端当前已锁定，请先输入锁定密码解锁后再执行该操作"
    );

    const backendLockedHtml = renderWithProviders(
      createElement(AppShell, {
        nav: makeNav(),
        store: lockStore,
        children: createElement("div", null, "主界面"),
      }),
      makeUiContext({
        clientLockState: {
          enabled: false,
          locked: false,
          corrupted: false,
          algorithm: "none",
          updated_at: null,
        },
      })
    );
    expect(backendLockedHtml).toContain('data-testid="client-lock-overlay"');
    expect(backendLockedHtml).toContain('data-testid="backend-lock-error"');
    expect(backendLockedHtml).toContain("客户端当前已锁定");

    lockStore.dispose();
  });
});

// ===========================================================================
// 5. C03 Explicit Host-Side Tool Consent (LAN Pairing Dialog & Settings UI)
// ===========================================================================

describe("C03 explicit host-side tool consent in LAN pairing dialog and settings trusted devices UI", () => {
  it("renders all 6 least-privilege tool checkboxes unchecked by default in LAN pairing dialog and passes explicit toggled ToolPermission into respond_lan_pair", async () => {
    setTauriWindowMock(true);
    invokeMock.mockResolvedValue(undefined);

    const { bridge, getHandlers } = createMockBridge({
      respondLanPair,
    });
    const pairStore = createDesktopStore({ bridge });
    await pairStore.start();

    const incomingSpki =
      "spki-99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";
    getHandlers().onLanPairIncoming?.({
      request_id: "lan-pair-req-c03",
      client_device_id: "mac-pro-ctrl",
      client_name: "MacBook Pro (Controller)",
      client_os: "macos",
      client_spki_sha256: incomingSpki,
      sas_code: "528419",
      requested_permission: "full_control",
      expires_at: "2027-01-01T00:00:00.000Z",
    });

    const html = renderWithProviders(
      createElement(ConnectionOverlays, { nav: makeNav(), store: pairStore }),
      makeUiContext()
    );

    expect(html).toContain('data-testid="lan-pair-tool-consent"');
    expect(html).toContain("主机工具显式授权（默认全部关闭）");
    expect(HOST_TOOL_CONSENT_OPTIONS).toHaveLength(6);

    // Verify all 6 required checkboxes are rendered and ALL default to unchecked (TOOL_PERMISSION_NONE).
    for (const opt of HOST_TOOL_CONSENT_OPTIONS) {
      expect(html).toContain(opt.label);
      const tagMatch = html.match(
        new RegExp(`<input[^>]*data-testid="lan-pair-tool-${opt.key}"[^>]*>`)
      );
      expect(tagMatch, `missing checkbox for ${opt.key}`).not.toBeNull();
      expect(tagMatch?.[0]).toContain('type="checkbox"');
      expect(tagMatch?.[0]).not.toContain("checked");
    }

    // Default state helper strictly equals TOOL_PERMISSION_NONE.
    let selected = createDefaultLanPairToolConsent();
    expect(selected).toEqual(TOOL_PERMISSION_NONE);

    // Host explicitly enables clipboard_read, file_upload, and terminal only.
    selected = toggleLanPairToolConsent(selected, "clipboard_read", true);
    selected = toggleLanPairToolConsent(selected, "file_upload", true);
    selected = toggleLanPairToolConsent(selected, "terminal", true);
    const expectedTools: ToolPermission = {
      clipboard_read: true,
      clipboard_write: false,
      file_upload: true,
      file_download: false,
      terminal: true,
      port_mapping: false,
    };
    expect(selected).toEqual(expectedTools);

    // Submitting approval invokes real Tauri command "respond_lan_pair" with explicit ToolPermission.
    await submitLanPairDecisionAction(
      pairStore,
      "lan-pair-req-c03",
      { action: "approve_full_control" },
      selected
    );

    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith("respond_lan_pair", {
      requestId: "lan-pair-req-c03",
      decision: { action: "approve_full_control" },
      toolPermission: expectedTools,
      tool_permission: expectedTools,
    });
    expect(pairStore.getSnapshot().controllerToolConsent[incomingSpki]).toEqual(expectedTools);
    expect(pairStore.getSnapshot().incomingLanPair).toBeNull();

    pairStore.dispose();
  });

  it("preserves C03 host-side tool consent pure helpers defaulting to TOOL_PERMISSION_NONE and invoking desktop_prefs_update with controller_tool_consent while keeping SettingsPage(security) visually minimal", async () => {
    setTauriWindowMock(true);
    const returnedPrefs = {
      theme: "light" as const,
      close_to_tray: true,
      close_action: "hide_to_tray" as const,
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
      assist_code_mode: "temporary" as const,
      proxy_protocol: "none" as const,
      proxy_host: "127.0.0.1",
      proxy_port: null,
      shortcuts: [],
      local_only_keys: [],
      win_key_map: "Command" as const,
      alt_key_map: "Option" as const,
    };
    invokeMock.mockResolvedValue(returnedPrefs);

    const { bridge } = createMockBridge({ desktopPrefsUpdate });
    const settingsStore = createDesktopStore({ bridge });
    const uiCtx = makeUiContext({
      updateDesktopPrefs: vi.fn(async (patch) => {
        await desktopPrefsUpdate(patch);
      }),
    });

    const chosenClient = uiCtx.trustedClientsState[0];
    const chosenSpki = chosenClient.spki_sha256!;

    const securityHtml = renderWithProviders(
      createElement(SettingsPage, {
        nav: makeNav({ route: { kind: "settings", tab: "security" } }),
        initialTab: "security",
        store: settingsStore,
      }),
      uiCtx
    );

    expect(securityHtml).toContain(chosenClient.name);
    expect(securityHtml).toContain("解除信任");
    expect(securityHtml).not.toContain(`data-testid="trusted-client-tool-consent-${chosenClient.uuid}"`);

    // Pure consent helpers strictly default to TOOL_PERMISSION_NONE and invoke desktop_prefs_update.
    let draft = resolveTrustedClientToolConsent(
      settingsStore.getSnapshot().controllerToolConsent,
      chosenSpki
    );
    expect(draft).toEqual(TOOL_PERMISSION_NONE);

    draft = toggleTrustedClientToolConsent(draft, "clipboard_write", true);
    draft = toggleTrustedClientToolConsent(draft, "file_download", true);
    draft = toggleTrustedClientToolConsent(draft, "port_mapping", true);

    const expectedTools: ToolPermission = {
      clipboard_read: false,
      clipboard_write: true,
      file_upload: false,
      file_download: true,
      terminal: false,
      port_mapping: true,
    };

    await saveControllerToolConsentAction(
      uiCtx.updateDesktopPrefs,
      chosenSpki,
      draft,
      settingsStore
    );

    expect(uiCtx.updateDesktopPrefs).toHaveBeenCalledWith({
      controller_tool_consent: {
        controller_spki_sha256: chosenSpki,
        tools: expectedTools,
      },
    });
    expect(invokeMock).toHaveBeenNthCalledWith(1, "desktop_prefs_update", {
      patch: {
        controller_tool_consent: {
          controller_spki_sha256: chosenSpki,
          tools: expectedTools,
        },
      },
    });
    expect(settingsStore.getSnapshot().controllerToolConsent[chosenSpki]).toEqual(expectedTools);

    // Resetting back to least-privilege sends TOOL_PERMISSION_NONE through desktop_prefs_update.
    await saveControllerToolConsentAction(
      uiCtx.updateDesktopPrefs,
      chosenSpki,
      { ...TOOL_PERMISSION_NONE },
      settingsStore
    );
    expect(invokeMock).toHaveBeenNthCalledWith(2, "desktop_prefs_update", {
      patch: {
        controller_tool_consent: {
          controller_spki_sha256: chosenSpki,
          tools: TOOL_PERMISSION_NONE,
        },
      },
    });
    expect(settingsStore.getSnapshot().controllerToolConsent[chosenSpki]).toEqual(
      TOOL_PERMISSION_NONE
    );

    settingsStore.dispose();
  });
});

// ===========================================================================
// 6. C12 Regression: App.tsx Assist Redeem Never Substitutes Host SPKI
// ===========================================================================

describe("C12 regression: App.tsx assist redeem never substitutes local host_spki_sha256 for controller_spki_sha256", () => {
  it("keeps controller_spki_sha256 empty on assist_redeem IPC even when hostRuntimeStatus.host_spki_sha256 is populated", async () => {
    setTauriWindowMock(true);

    const localHostEngineSpki =
      "spki-local-host-engine-99887766554433221100ffeeddccbbaa9988776655443322";
    const authoritativeControllerSpki =
      "spki-real-controller-client-0123456789abcdef0123456789abcdef01234567";

    // Pure request builder sanitizes inputs and strictly leaves controller_spki_sha256 empty.
    const built = buildAssistRedeemRequest("641 730 578", " k7m9p2 ", {
      device_id: "local-ctrl-host",
      device_name: "My Controller Mac",
    });
    expect(built).toEqual({
      nine_digit_code: "641730578",
      temp_code: "K7M9P2",
      controller_device_id: "local-ctrl-host",
      controller_spki_sha256: "",
      controller_name: "My Controller Mac",
    });

    const redeemedGrant = makeGrant({
      session_id: "sess-app-c12",
      target_device_id: "remote-partner-device",
      controller_spki_sha256: authoritativeControllerSpki,
    });
    invokeMock.mockResolvedValueOnce({
      assist_id: "assist-app-c12",
      target_device_id: "remote-partner-device",
      target_spki_sha256:
        "spki-remote-host-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      grant: redeemedGrant,
    });

    const { bridge } = createMockBridge({
      fetchHostStatus: vi.fn(async () =>
        makeHostStatus({ host_spki_sha256: localHostEngineSpki })
      ),
      fetchLocalHostState: vi.fn(async () => ({
        ...DEFAULT_LOCAL_HOST,
        device_id: "local-ctrl-host",
        device_name: "My Controller Mac",
      })),
      assistRedeem,
    });
    const store = createDesktopStore({ bridge });
    await store.hydrate();

    // Confirm local host engine SPKI is actively populated in store state.
    expect(store.getSnapshot().hostRuntimeStatus?.host_spki_sha256).toBe(localHostEngineSpki);

    // Invoke the exact App.tsx redeem path against the hydrated store + real tauriBridge.assistRedeem.
    const resp = await redeemAssistCodeWithStore("641 730 578", " k7m9p2 ", store);

    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith("assist_redeem", {
      request: {
        nine_digit_code: "641730578",
        temp_code: "K7M9P2",
        controller_device_id: "local-ctrl-host",
        controller_spki_sha256: "",
        controller_name: "My Controller Mac",
      },
    });
    const sentReq = (
      invokeMock.mock.calls[0]?.[1] as { request: { controller_spki_sha256: string } }
    ).request;
    expect(sentReq.controller_spki_sha256).not.toBe(localHostEngineSpki);
    expect(sentReq.controller_spki_sha256).not.toBe(PREVIEW_CONTROLLER_SPKI_SHA256);

    // Store captures the backend-authoritative controller SPKI returned inside the grant.
    expect(resp.grant.controller_spki_sha256).toBe(authoritativeControllerSpki);
    expect(store.getSnapshot().activeGrant?.controller_spki_sha256).toBe(
      authoritativeControllerSpki
    );
    expect(store.getSnapshot().redeemedAssist?.grant.controller_spki_sha256).toBe(
      authoritativeControllerSpki
    );

    // Static guard: App.tsx code must NEVER read `.host_spki_sha256`.
    const appSource = PRODUCTION_DESKTOP_SOURCES["../App.tsx"];
    expect(appSource).not.toMatch(/\.host_spki_sha256\b/);

    store.dispose();
  });
});

describe("Controlled-host visual effects: HostControlledBar, AppShell blue card, and DeviceDetailPage banner", () => {
  it("mounts <HostControlledBar /> on ?window=host-controlled and formats elapsed duration cleanly", () => {
    expect(isHostControlledWindow("?window=host-controlled&count=1&name=Mac")).toBe(true);
    expect(isHostControlledWindow("?window=send-float")).toBe(false);
    expect(isHostControlledWindow("")).toBe(false);

    expect(formatElapsedDuration(1_000, 3_665_000)).toBe("01:01:04");
    expect(formatElapsedDuration(null, 5_000)).toBe("00:00:00");

    const parsed = parseHostControlledFromUrl(
      "?window=host-controlled&count=1&name=fireworksdeMacBook-Air&view_only=0&started_at=1000"
    );
    expect(parsed.active_sessions).toBe(1);
    expect(parsed.controllers[0]?.name).toBe("fireworksdeMacBook-Air");
    expect(parsed.controllers[0]?.view_only).toBe(false);

    const html = renderToStaticMarkup(
      RootEntry({
        search:
          "?window=host-controlled&count=1&name=fireworksdeMacBook-Air&view_only=0&started_at=1000",
      })
    );
    expect(html).toContain('data-testid="host-controlled-bar"');
    expect(html).toContain("fireworksdeMacBook-Air 正在控制此电脑");
    expect(html).toContain("断开");

    const multiHtml = renderToStaticMarkup(
      createElement(HostControlledBar as (props: { initialSnapshot: { active_sessions: number; controllers: Array<{ uuid: string; name: string; view_only: boolean }>; started_at_ms: number } }) => ReactElement, {
        initialSnapshot: {
          active_sessions: 2,
          controllers: [
            { uuid: "u1", name: "MacBook-Air", view_only: false },
            { uuid: "u2", name: "iPad Pro", view_only: true },
          ],
          started_at_ms: Date.now() - 65_000,
        },
      })
    );
    expect(multiHtml).toContain("当前有 2 台设备正在控制此电脑");
  });

  it("renders UU blue sidebar 本机被控中 card in AppShell and 被控中 banner on local DeviceDetailPage when hosted", async () => {
    const localDevice: MockDevice = {
      id: "local-win-pc",
      deviceCode: "641 730 578",
      os: "windows",
      category: "computer",
      name: "FIREWORKS",
      online: true,
      isLocal: true,
      ip: "192.168.5.10",
      resolution: "3840x2160",
      lastSeen: "在线",
      systemVersion: "Windows 11",
    };

    const { bridge } = createMockBridge({
      fetchHostStatus: vi.fn(async () => makeHostStatus({ active_sessions: 1 })),
      fetchLocalHostState: vi.fn(async () => ({
        ...DEFAULT_LOCAL_HOST,
        device_id: "local-win-pc",
        device_name: "FIREWORKS",
        active_sessions: 1,
      })),
    });
    const store = createDesktopStore({ bridge });
    await store.hydrate();

    const ui = makeUiContext({
      hostStatusState: makeHostStatus({ active_sessions: 1 }),
      trustedClientsState: [],
      hostControlledPeers: [
        { uuid: "mac-ctrl-1", name: "fireworksdeMacBook-Air", view_only: false, os: "macos" },
      ],
      hostControlledSinceMs: Date.now() - 12_000,
    });
    const nav = makeNav({
      devices: [localDevice],
      route: { kind: "device", deviceId: "local-win-pc" },
    });

    const shellHtml = renderWithProviders(
      createElement(AppShell, {
        nav,
        store,
        children: createElement(DeviceDetailPage, { nav, device: localDevice }),
      }),
      ui
    );

    expect(shellHtml).toContain('data-testid="sidebar-host-controlled-card"');
    expect(shellHtml).toContain("本机被控中");
    expect(shellHtml).toContain("当前有 1 台设备正在控制此电脑");
    expect(shellHtml).toContain('data-testid="local-host-controlled-banner"');
    expect(shellHtml).toContain("被控中");
    expect(shellHtml).toContain("断开所有远控");
    expect(shellHtml).not.toContain("mac-ctrl-1");

    // Shared canonical selector produces deterministic merged state without UI duplication.
    const merged = selectHostControlledSummary({
      hostControlled: {
        active_sessions: 1,
        controllers: [
          { uuid: "mac-ctrl-1", name: "fireworksdeMacBook-Air", view_only: false, os: "macos" },
        ],
        started_at_ms: 123456,
      },
      hostControlledAuthoritative: true,
      trustedClients: [],
      hostStatus: makeHostStatus({ active_sessions: 0 }),
      localHost: { ...DEFAULT_LOCAL_HOST, active_sessions: 0 },
    });
    expect(merged.activeSessions).toBe(1);
    expect(merged.controllers).toHaveLength(1);
    expect(merged.controllers[0]?.os).toBe("macos");
    expect(merged.startedAtMs).toBe(123456);

    // Authoritative 0 snapshot MUST override stale hostStatus / localHost / trustedClients / fallbackPeers
    // so a disconnected banner can NEVER resurrect from lagging mirrors.
    const authoritativeZero = selectHostControlledSummary({
      hostControlled: {
        active_sessions: 0,
        controllers: [],
        started_at_ms: null,
      },
      hostControlledAuthoritative: true,
      fallbackPeers: [
        { uuid: "mac-ctrl-1", name: "fireworksdeMacBook-Air", view_only: false, os: "macos" },
      ],
      fallbackStartedAtMs: 123456,
      trustedClients: [
        {
          uuid: "mac-ctrl-1",
          name: "fireworksdeMacBook-Air",
          permission: {
            view: true,
            list_apps: true,
            launch: true,
            input_mouse: true,
            input_keyboard: true,
            input_touch: true,
            input_pen: true,
            input_controller: true,
            clipboard_read: false,
            clipboard_write: false,
            file_transfer: false,
            server_cmd: false,
          },
          always_use_virtual_display: false,
          connected: true,
          spki_sha256: null,
          paired_at: null,
        },
      ],
      hostStatus: makeHostStatus({ active_sessions: 1 }),
      localHost: { ...DEFAULT_LOCAL_HOST, active_sessions: 1 },
    });
    expect(authoritativeZero.activeSessions).toBe(0);
    expect(authoritativeZero.controllers).toEqual([]);
    expect(authoritativeZero.startedAtMs).toBeNull();

    // Static regression guard: HostControlledBar must pull `getHostControlledState` and never
    // re-subscribe event listeners on `snapshot.controllers.length` changes.
    const barSource = PRODUCTION_DESKTOP_SOURCES["./HostControlledBar.tsx"];
    expect(barSource).toContain("getHostControlledState");
    expect(barSource).not.toMatch(/\[\s*closeOverlayWindow\s*,\s*snapshot\.controllers\.length\s*\]/);
    expect(barSource).toMatch(/\}\s*,\s*\[\s*closeOverlayWindow\s*\]\s*\)/);

    store.dispose();
  });
});
