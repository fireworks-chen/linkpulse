import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const { invokeMock, listenMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  listenMock: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: invokeMock,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: listenMock,
}));

import {
  assistCreateTicket,
  assistRedeem,
  clientLockVerify,
  clipboardSyncText,
  confirmQrLogin,
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  desktopPrefsUpdate,
  deviceRemarkSet,
  ENGINE_EVENT_NAMES,
  EXISTING_TAURI_COMMANDS,
  favoriteAdd,
  fetchHostStatus,
  fileTransferStart,
  getActiveSession,
  getLastRedeemedAssist,
  isClientLockCorruptedError,
  isClientLockedError,
  isCommandUnavailableError,
  isTauriRuntime,
  portForwardList,
  PREVIEW_CONTROLLER_SPKI_SHA256,
  resetBrowserPreviewState,
  respondLanPair,
  sendHostSas,
  startRemoteSession,
  subscribeEngineEvents,
  TauriBridgeError,
  terminalOpen,
  V3_TAURI_COMMANDS,
  type DesktopBridge,
  type EngineEventHandlers,
} from "../lib/tauriBridge";
import { buildSessionRequest, negotiateStreamConfig } from "../lib/streamNegotiation";
import {
  DEFAULT_TOOL_CAPABILITIES,
  SESSION_PERMISSION_CONTROL_ONLY,
  SESSION_PERMISSION_VIEW_ONLY,
  TOOL_PERMISSION_ALL,
  TOOL_PERMISSION_NONE,
  type AssistDeviceIdentity,
  type AssistRedeemRequest,
  type AssistRedeemResponse,
  type AuthResponse,
  type AuthSessionState,
  type DeviceInfo,
  type HostCapabilities,
  type HostRuntimeStatus,
  type NativeSessionDescriptor,
  type PartnerFavorite,
  type SessionGrant,
  type SessionRequest,
  type ToolPermission,
  type TrustedHostRecord,
} from "../types";
import {
  capabilitiesGate,
  createDesktopStore,
  deriveAccountIdentityKey,
  extractSessionEventMeta,
  useDesktopSelector,
  useDesktopStore,
} from "./store";
import { deriveTargetHostCapabilities, resolveTargetSessionGrant } from "./OsIcon";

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

function makeGrant(overrides: Partial<SessionGrant> = {}): SessionGrant {
  return {
    session_id: "sess-grant-1",
    target_device_id: "workstation",
    token: "grant-token-1",
    expires_at: "2027-01-01T00:00:00.000Z",
    candidates: [],
    controller_spki_sha256: "spki-test",
    allowed_permissions: {
      view: true,
      input: true,
      tools: { ...TOOL_PERMISSION_ALL },
    },
    revoked: false,
    ...overrides,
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

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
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
    confirmQrLogin: vi.fn(async (qrId: string) => ({ qr_id: qrId, status: "confirmed" as const })),
    fetchDevices: vi.fn(async () => []),
    refreshDevices: vi.fn(async () => []),
    fetchLocalHostState: vi.fn(async () => ({ ...DEFAULT_LOCAL_HOST })),
    updateAllowRemote: vi.fn(async (allow: boolean) => ({
      ...DEFAULT_LOCAL_HOST,
      allow_remote: allow,
    })),
    fetchHostStatus: vi.fn(async (): Promise<HostRuntimeStatus> => ({
      contract_version: 1,
      support_level: "full_host",
      allow_remote: true,
      engine_installed: true,
      engine_running: true,
      view_only_enforced: false,
      active_sessions: 0,
      host_spki_sha256: "spki-local",
      degradation: null,
      missing_permissions: [],
      capabilities: makeHostCaps(),
      summary: "ready",
      updated_at: "2026-12-27T00:00:00.000Z",
    })),
    getHostControlledState: vi.fn(async () => ({
      active_sessions: 0,
      controllers: [],
      started_at_ms: null,
    })),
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
      makeDescriptor("sess-default", req.target_device_id)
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
    assistGetIdentity: vi.fn(async () => {
      throw new TauriBridgeError(
        "assist_get_identity",
        "command_unavailable",
        "远程协助模块尚未启用"
      );
    }),
    assistSetConfig: vi.fn(),
    assistCreateTicket: vi.fn(),
    assistRedeem: vi.fn(),
    assistRevokeTicket: vi.fn(),
    favoriteList: vi.fn(async () => {
      throw new TauriBridgeError("favorite_list", "command_unavailable", "收藏服务尚未启用");
    }),
    favoriteAdd: vi.fn(),
    favoriteRemove: vi.fn(),
    deviceRemarkList: vi.fn(async () => ({})),
    deviceRemarkSet: vi.fn(),
    deviceRemarkRemove: vi.fn(),
    desktopPrefsGet: vi.fn(async () => {
      throw new TauriBridgeError(
        "desktop_prefs_get",
        "command_unavailable",
        "桌面配置服务尚未启用"
      );
    }),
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
    getHandlers: () => {
      if (!capturedHandlers) {
        throw new Error("subscribeEngineEvents was not called yet");
      }
      return capturedHandlers;
    },
    unlistenSpy,
  };
}

function setTauriWindowMock(enabled: boolean) {
  const g = globalThis as Record<string, unknown>;
  if (enabled) {
    g.window = { __TAURI_INTERNALS__: {} };
  } else {
    delete g.window;
  }
}

afterEach(() => {
  invokeMock.mockReset();
  listenMock.mockReset();
  setTauriWindowMock(false);
  resetBrowserPreviewState();
});

describe("capabilitiesGate (HostCapabilities + SessionGrant)", () => {
  const fixedNowMs = Date.parse("2026-12-27T12:00:00.000Z");

  it("denies all features with clear Chinese reason when hostCaps is missing", () => {
    const gates = capabilitiesGate(null, makeGrant(), { nowMs: fixedNowMs });
    for (const gate of Object.values(gates)) {
      expect(gate.enabled).toBe(false);
      expect(gate.reason).toContain("尚未获取目标主机能力信息");
    }
  });

  it("denies all features when grant is revoked or expired", () => {
    const caps = makeHostCaps();

    const revoked = capabilitiesGate(caps, makeGrant({ revoked: true }), {
      nowMs: fixedNowMs,
    });
    expect(revoked.remoteDesktop.enabled).toBe(false);
    expect(revoked.terminal.enabled).toBe(false);
    expect(revoked.remoteDesktop.reason).toContain("撤销");

    const expired = capabilitiesGate(
      caps,
      makeGrant({ expires_at: "2026-12-27T11:59:59.000Z" }),
      { nowMs: fixedNowMs }
    );
    expect(expired.viewOnly.enabled).toBe(false);
    expect(expired.fileTransfer.enabled).toBe(false);
    expect(expired.fileTransfer.reason).toContain("过期");
  });

  it("enforces host bus_tls_h2 and per-tool capability flags even when grant allows all tools", () => {
    const noBusCaps = makeHostCaps({
      tools: { ...DEFAULT_TOOL_CAPABILITIES, terminal: true, port_mapping: true },
    });
    const noBusGates = capabilitiesGate(noBusCaps, makeGrant(), { nowMs: fixedNowMs });
    expect(noBusGates.remoteDesktop.enabled).toBe(true);
    expect(noBusGates.terminal.enabled).toBe(false);
    expect(noBusGates.terminal.reason).toContain(":48191");
    expect(noBusGates.portMapping.enabled).toBe(false);
    expect(noBusGates.fileTransfer.enabled).toBe(false);
    expect(noBusGates.clipboardRead.enabled).toBe(false);

    const selectiveHost = makeHostCaps({
      tools: {
        bus_tls_h2: true,
        terminal: false,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: false,
        file_transfer: true,
        drag_drop: false,
        host_send_float: true,
      },
    });
    const gates = capabilitiesGate(selectiveHost, makeGrant(), { nowMs: fixedNowMs });
    expect(gates.terminal.enabled).toBe(false);
    expect(gates.terminal.reason).toContain("未开放远端终端");
    expect(gates.portMapping.enabled).toBe(true);
    expect(gates.dragDrop.enabled).toBe(false);
    expect(gates.dragDrop.reason).toContain("拖放");
    expect(gates.hostSendFloat.enabled).toBe(true);
    expect(gates.clipboardFiles.enabled).toBe(false);
  });

  it("strictly enforces least-privilege SessionGrant permissions (control_only / view_only / partial tools)", () => {
    const fullCaps = makeHostCaps();

    // control_only: media view+input+SAS allowed, all 6 host tools explicitly disabled.
    const controlOnlyGates = capabilitiesGate(
      fullCaps,
      makeGrant({ allowed_permissions: SESSION_PERMISSION_CONTROL_ONLY }),
      { nowMs: fixedNowMs }
    );
    expect(controlOnlyGates.remoteDesktop.enabled).toBe(true);
    expect(controlOnlyGates.viewOnly.enabled).toBe(true);
    expect(controlOnlyGates.sendSas.enabled).toBe(true);
    expect(controlOnlyGates.terminal.enabled).toBe(false);
    expect(controlOnlyGates.terminal.reason).toContain("未授予远端终端权限");
    expect(controlOnlyGates.portMapping.enabled).toBe(false);
    expect(controlOnlyGates.fileTransfer.enabled).toBe(false);
    expect(controlOnlyGates.fileUpload.enabled).toBe(false);
    expect(controlOnlyGates.fileDownload.enabled).toBe(false);
    expect(controlOnlyGates.clipboardRead.enabled).toBe(false);
    expect(controlOnlyGates.clipboardWrite.enabled).toBe(false);

    // view_only: view allowed, remote control & SAS & tools disabled.
    const viewOnlyGates = capabilitiesGate(
      fullCaps,
      makeGrant({ allowed_permissions: SESSION_PERMISSION_VIEW_ONLY }),
      { nowMs: fixedNowMs }
    );
    expect(viewOnlyGates.viewOnly.enabled).toBe(true);
    expect(viewOnlyGates.remoteDesktop.enabled).toBe(false);
    expect(viewOnlyGates.remoteDesktop.reason).toContain("仅授予观看权限");
    expect(viewOnlyGates.sendSas.enabled).toBe(false);
    expect(viewOnlyGates.terminal.enabled).toBe(false);

    // Partial tool grant: upload + clipboard_read only.
    const partialGrant = makeGrant({
      allowed_permissions: {
        view: true,
        input: true,
        tools: {
          ...TOOL_PERMISSION_NONE,
          file_upload: true,
          clipboard_read: true,
        },
      },
    });
    const partialGates = capabilitiesGate(fullCaps, partialGrant, { nowMs: fixedNowMs });
    expect(partialGates.fileTransfer.enabled).toBe(true);
    expect(partialGates.fileUpload.enabled).toBe(true);
    expect(partialGates.fileDownload.enabled).toBe(false);
    expect(partialGates.dragDrop.enabled).toBe(true);
    expect(partialGates.hostSendFloat.enabled).toBe(false);
    expect(partialGates.clipboardRead.enabled).toBe(true);
    expect(partialGates.clipboardWrite.enabled).toBe(false);
    expect(partialGates.clipboardFiles.enabled).toBe(true);
  });

  it("keeps tools and SAS fail-closed when grant is null, and reflects host degradation levels", () => {
    const fullCaps = makeHostCaps();
    const ungranted = capabilitiesGate(fullCaps, null, { nowMs: fixedNowMs });
    expect(ungranted.remoteDesktop.enabled).toBe(true);
    expect(ungranted.viewOnly.enabled).toBe(true);
    expect(ungranted.sendSas.enabled).toBe(false);
    expect(ungranted.terminal.enabled).toBe(false);
    expect(ungranted.portMapping.enabled).toBe(false);
    expect(ungranted.fileTransfer.enabled).toBe(false);

    const viewOnlyHost = makeHostCaps({
      support_level: "view_only_host",
      virtual_display: "driver_missing",
      audio_capture: "unavailable_muted",
    });
    const hostDegraded = capabilitiesGate(viewOnlyHost, makeGrant(), { nowMs: fixedNowMs });
    expect(hostDegraded.viewOnly.enabled).toBe(true);
    expect(hostDegraded.remoteDesktop.enabled).toBe(false);
    expect(hostDegraded.sendSas.enabled).toBe(false);
    expect(hostDegraded.virtualDisplay.enabled).toBe(false);
    expect(hostDegraded.virtualDisplay.reason).toContain("SudoVDA");
    expect(hostDegraded.audio.enabled).toBe(false);

    const controllerOnly = makeHostCaps({ support_level: "controller_only_fallback" });
    const fallbackGates = capabilitiesGate(controllerOnly, null, { nowMs: fixedNowMs });
    expect(fallbackGates.remoteDesktop.enabled).toBe(false);
    expect(fallbackGates.viewOnly.enabled).toBe(false);
  });

  it("separates :48191 host bus capability from authorization, ignores probe_port, and unlocks paired LAN hosts", () => {
    const emptyStore = createDesktopStore({ bridge: createMockBridge().bridge }).getSnapshot();

    // 1. Legacy probe_port alone NEVER fabricates :48191 bus capability.
    const probeOnlyDevice: DeviceInfo = {
      device_id: "legacy-probe-only",
      name: "Legacy Probe",
      os: "windows",
      os_version: "Windows 11",
      status: "online",
      latency_ms: 4,
      connection_label: "4ms",
      display_label: "1080P 60Hz",
      codec_label: "HEVC",
      capabilities: {
        os: "windows",
        max_resolution: "1920x1080",
        max_fps: 60,
        codecs: ["hevc"],
        chroma_444: false,
        virtual_display: true,
      },
      candidates: [],
      allow_remote: true,
      probe_port: 47990,
      lan_ctrl_port: null,
      host_capabilities: null,
      is_trusted: true,
    };
    const probeCaps = deriveTargetHostCapabilities(probeOnlyDevice, emptyStore);
    expect(probeCaps?.tools?.bus_tls_h2).toBe(false);
    expect(resolveTargetSessionGrant(probeOnlyDevice, emptyStore)).toBeNull();

    // 2. Unpaired LAN host with :48191 port advertises bus capability, while staying fail-closed
    //    on authorization (reason says authorization missing, NOT ":48191 bus disabled").
    const unpairedLanDevice: DeviceInfo = {
      ...probeOnlyDevice,
      device_id: "unpaired-lan-host",
      lan_ctrl_port: 48191,
      is_trusted: false,
    };
    const unpairedCaps = deriveTargetHostCapabilities(unpairedLanDevice, emptyStore);
    expect(unpairedCaps?.tools?.bus_tls_h2).toBe(true);
    const unpairedGrant = resolveTargetSessionGrant(unpairedLanDevice, emptyStore);
    expect(unpairedGrant).toBeNull();
    const unpairedGates = capabilitiesGate(unpairedCaps, unpairedGrant, { nowMs: fixedNowMs });
    expect(unpairedGates.fileTransfer.enabled).toBe(false);
    expect(unpairedGates.fileTransfer.reason).not.toContain("未启用 :48191");
    expect(unpairedGates.fileTransfer.reason).toContain("尚未获得");
    expect(unpairedGates.terminal.enabled).toBe(false);
    expect(unpairedGates.terminal.reason).not.toContain("未启用 :48191");

    // 3. Paired LAN trusted host unlocks :48191 tools without a cloud Control Server activeGrant.
    const pairedLanDevice: DeviceInfo = {
      ...unpairedLanDevice,
      device_id: "paired-lan-host",
      is_trusted: true,
      trust_origin: "lan_interactive",
      host_capabilities: makeHostCaps({ lan_ctrl_port: 48191 }),
    };
    const pairedCaps = deriveTargetHostCapabilities(pairedLanDevice, emptyStore);
    const pairedGrant = resolveTargetSessionGrant(pairedLanDevice, emptyStore);
    expect(pairedGrant).not.toBeNull();
    const pairedGates = capabilitiesGate(pairedCaps, pairedGrant, { nowMs: fixedNowMs });
    expect(pairedGates.fileTransfer.enabled).toBe(true);
    expect(pairedGates.terminal.enabled).toBe(true);
    expect(pairedGates.portMapping.enabled).toBe(true);
  });

  it("clamps negotiated stream width/height against targetDevice.capabilities.max_resolution", () => {
    const macTarget: DeviceInfo = {
      device_id: "mac-studio",
      name: "Mac Studio",
      os: "macos",
      os_version: "macOS 15",
      status: "online",
      latency_ms: 3,
      connection_label: "LAN",
      display_label: "2560×1600 60Hz",
      codec_label: "HEVC",
      capabilities: {
        os: "macos",
        max_resolution: "2560x1600",
        max_fps: 60,
        codecs: ["hevc", "h264"],
        chroma_444: false,
        virtual_display: false,
      },
      candidates: [],
      allow_remote: true,
    };

    const negotiated = negotiateStreamConfig("original", macTarget, {
      logicalWidth: 3840,
      logicalHeight: 2160,
      devicePixelRatio: 1,
    });
    expect(negotiated.width).toBeLessThanOrEqual(2560);
    expect(negotiated.height).toBeLessThanOrEqual(1600);
    expect(negotiated.width).toBe(2560);
    expect(negotiated.height).toBe(1440);
    expect(negotiated.fps).toBe(60);
  });
});

describe("DesktopStore event sequencing, deduplication, and first_frame_presented", () => {
  it("extracts flattened and nested SessionEventMeta identically", () => {
    expect(
      extractSessionEventMeta({
        session_id: "s-1",
        attempt_id: "att-1",
        seq: 7,
      })
    ).toEqual({ attemptId: "att-1", sessionId: "s-1", seq: 7 });

    expect(
      extractSessionEventMeta({
        session_id: "",
        meta: { attempt_id: "att-2", session_id: "s-2", seq: 11 },
      })
    ).toEqual({ attemptId: "att-2", sessionId: "s-2", seq: 11 });
  });

  it("drops duplicate seq, out-of-order seq, and stale/mismatched attempt_id events without mutating snapshot", async () => {
    const { bridge, getHandlers } = createMockBridge();
    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const notifySpy = vi.fn();
    const unsub = store.subscribe(notifySpy);

    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 1,
        target_device_id: "workstation",
        phase: "connecting",
        message: "正在探测主机",
      })
    ).toEqual({ accepted: true });

    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 3,
        target_device_id: "workstation",
        phase: "streaming",
        message: "已打开原生 GPU 串流窗口",
      })
    ).toEqual({ accepted: true });

    const snapAtSeq3 = store.getSnapshot();
    const notifyCountAtSeq3 = notifySpy.mock.calls.length;

    // Duplicate seq=3 must be dropped and keep snapshot reference identical.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 3,
        target_device_id: "workstation",
        phase: "streaming",
        message: "重复事件",
      })
    ).toEqual({ accepted: false, reason: "duplicate_seq" });

    // Out-of-order lower seq=2 must be dropped.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 2,
        target_device_id: "workstation",
        phase: "launching",
        message: "迟到的启动阶段",
      })
    ).toEqual({ accepted: false, reason: "out_of_order_seq" });

    // Unsequenced event after sequenced stream must be dropped.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 0,
        target_device_id: "workstation",
        phase: "connecting",
        message: "旧版无序号事件",
      })
    ).toEqual({ accepted: false, reason: "unsequenced_after_sequenced" });

    // Different attempt_id arriving while att-1 is active must be dropped even with seq=99.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-old",
        session_id: "sess-old",
        seq: 99,
        target_device_id: "workstation",
        phase: "first_frame_presented",
        message: "来自其他尝试的过期事件",
      })
    ).toEqual({ accepted: false, reason: "mismatched_session" });

    expect(store.getSnapshot()).toBe(snapAtSeq3);
    expect(notifySpy.mock.calls.length).toBe(notifyCountAtSeq3);

    // Transition to a newer attempt via bindAttempt retires att-1.
    store.bindAttempt("att-2", "sess-2");
    handlers.onSessionStatus?.({
      meta: { attempt_id: "att-2", session_id: "sess-2", seq: 1 },
      session_id: "sess-2",
      target_device_id: "workstation",
      phase: "connecting",
      message: "第二次连接开始",
    });
    expect(store.getSnapshot().connection?.lastSeq).toBe(1);

    // Late event from retired att-1 with HIGHER seq=42 must be strictly rejected!
    expect(
      store.handleSessionStatus({
        attempt_id: "att-1",
        session_id: "sess-1",
        seq: 42,
        target_device_id: "workstation",
        phase: "first_frame_presented",
        message: "旧 attempt 迟到高序号事件",
      })
    ).toEqual({ accepted: false, reason: "stale_attempt" });
    expect(store.getSnapshot().connection?.firstFramePresented).toBe(false);
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

    unsub();
    store.dispose();
  });

  it("closes connecting overlay upon first_frame_presented and never reopens on stale events", async () => {
    const { bridge, getHandlers } = createMockBridge();
    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const startPromise = store.startConnection(makeRequest("workstation"), {
      attemptId: "att-frame",
    });

    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);
    expect(store.getSnapshot().connection?.firstFramePresented).toBe(false);

    handlers.onSessionStatus?.({
      attempt_id: "att-frame",
      session_id: "sess-default",
      seq: 1,
      target_device_id: "workstation",
      phase: "launching",
      message: "正在启动远端桌面",
    });
    expect(store.getSnapshot().connection?.stage).toBe("launching");
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

    await startPromise;
    expect(store.getSnapshot().connection?.stage).toBe("streaming");
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

    // Real GPU SwapChain / CAMetalLayer first frame presented closes the connecting overlay!
    handlers.onSessionStatus?.({
      attempt_id: "att-frame",
      session_id: "sess-default",
      seq: 3,
      target_device_id: "workstation",
      phase: "first_frame_presented",
      message: "首帧画面已渲染",
    });
    expect(store.getSnapshot().connection?.stage).toBe("presented");
    expect(store.getSnapshot().connection?.firstFramePresented).toBe(true);
    expect(store.getSnapshot().connection?.overlayVisible).toBe(false);

    // Delayed unseen lower-seq streaming event must drop as out_of_order_seq and not reopen overlay.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 2,
        target_device_id: "workstation",
        phase: "streaming",
        message: "延迟消息",
      })
    ).toEqual({ accepted: false, reason: "out_of_order_seq" });
    // Re-delivered already-seen seq=1 drops as duplicate_seq.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 1,
        target_device_id: "workstation",
        phase: "launching",
        message: "重复消息",
      })
    ).toEqual({ accepted: false, reason: "duplicate_seq" });
    expect(store.getSnapshot().connection?.overlayVisible).toBe(false);

    // Three-signal recovery hint transitions stage to recovering with warning notice, then restores presented.
    expect(
      store.handleSessionStatus({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 4,
        target_device_id: "workstation",
        phase: "decode_stall",
        message: "解码连续异常，正在请求关键帧恢复",
      })
    ).toEqual({ accepted: true });
    expect(store.getSnapshot().connection?.stage).toBe("recovering");
    expect(store.getSnapshot().connection?.overlayVisible).toBe(false);
    expect(store.getSnapshot().notices[0]?.tone).toBe("warning");

    expect(
      store.handleSessionStatus({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 5,
        target_device_id: "workstation",
        phase: "network_okay",
        message: "网络连接已恢复稳定",
      })
    ).toEqual({ accepted: true });
    expect(store.getSnapshot().connection?.stage).toBe("presented");

    // Session end clears active session and retires attempt so subsequent late events drop.
    expect(
      store.handleSessionEnded({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 6,
        target_device_id: "workstation",
        reason: "已断开远程会话",
      })
    ).toEqual({ accepted: true });
    expect(store.getSnapshot().activeSession).toBeNull();
    expect(store.getSnapshot().connection?.stage).toBe("ended");

    expect(
      store.handleSessionStatus({
        attempt_id: "att-frame",
        session_id: "sess-default",
        seq: 7,
        target_device_id: "workstation",
        phase: "streaming",
        message: "结束后的延迟状态",
      })
    ).toEqual({ accepted: false, reason: "stale_attempt" });

    store.dispose();
  });

  it("handles all 9 real engine events reactively", async () => {
    const { bridge, getHandlers } = createMockBridge();
    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const sampleDevice: DeviceInfo = {
      device_id: "dev-1",
      name: "Studio PC",
      os: "windows",
      os_version: "Windows 11",
      status: "online",
      latency_ms: 2,
      connection_label: "2ms · 局域网直连",
      display_label: "4K 120Hz",
      codec_label: "HEVC",
      capabilities: {
        os: "windows",
        max_resolution: "3840x2160",
        max_fps: 120,
        codecs: ["hevc", "h264"],
        chroma_444: true,
        virtual_display: true,
      },
      candidates: [],
    };

    handlers.onDevicesUpdated([sampleDevice]);
    handlers.onHostStateUpdated({ ...DEFAULT_LOCAL_HOST, active_sessions: 1 });
    handlers.onConnectionStateChanged("connected");
    handlers.onWolExecuted?.({ target_device_id: "dev-1", mac_address: "AA:BB:CC:DD:EE:FF" });
    handlers.onHostRuntimeStatus?.({
      contract_version: 1,
      support_level: "full_host",
      allow_remote: true,
      engine_installed: true,
      engine_running: true,
      view_only_enforced: false,
      active_sessions: 1,
      missing_permissions: [],
      capabilities: makeHostCaps(),
      summary: "运行中",
      updated_at: "2026-12-27T00:00:00.000Z",
    });
    handlers.onHostNotice?.("已批准设备连接");
    handlers.onLanPairIncoming?.({
      request_id: "req-1",
      client_device_id: "mac-1",
      client_name: "MacBook Pro",
      client_os: "macos",
      client_spki_sha256: "spki-mac",
      sas_code: "482910",
      requested_permission: "full_control",
      expires_at: "2026-12-27T01:00:00.000Z",
    });

    const snap = store.getSnapshot();
    expect(snap.devices).toHaveLength(1);
    expect(snap.localHost.active_sessions).toBe(1);
    expect(snap.auth.connection_state).toBe("connected");
    expect(snap.lastWolEvent?.mac_address).toBe("AA:BB:CC:DD:EE:FF");
    expect(snap.hostRuntimeStatus?.active_sessions).toBe(1);
    expect(snap.incomingLanPair?.sas_code).toBe("482910");
    expect(snap.notices.length).toBeGreaterThanOrEqual(2);

    store.dispose();
  });
});

describe("DesktopStore cancellation, re-entrancy races, and listener cleanup", () => {
  it("discards stale resolution and stops zombie session when cancelled mid-handshake", async () => {
    const deferred = createDeferred<NativeSessionDescriptor>();
    const stopSpy = vi.fn(async () => {});
    const { bridge } = createMockBridge({
      startRemoteSession: vi.fn(() => deferred.promise),
      stopRemoteSession: stopSpy,
    });
    const store = createDesktopStore({ bridge });
    await store.start();

    const p1 = store.startConnection(makeRequest("workstation"));
    expect(store.getSnapshot().connection?.overlayVisible).toBe(true);

    // User cancels before start_remote_session finishes.
    await store.cancelConnection();
    expect(store.getSnapshot().connection).toBeNull();
    expect(store.getSnapshot().activeSession).toBeNull();
    expect(stopSpy).toHaveBeenCalledTimes(1);

    // Late backend event for cancelled unbound target must be dropped.
    expect(
      store.handleSessionStatus({
        attempt_id: "late-rust-att",
        session_id: "sess-zombie",
        seq: 1,
        target_device_id: "workstation",
        phase: "launching",
        message: "已取消的迟到事件",
      })
    ).toEqual({ accepted: false, reason: "stale_attempt" });

    // Now the in-flight RPC resolves with a zombie session descriptor!
    deferred.resolve(makeDescriptor("sess-zombie", "workstation"));
    const result = await p1;

    expect(result).toBeNull();
    expect(store.getSnapshot().activeSession).toBeNull();
    expect(store.getSnapshot().connection).toBeNull();
    // Second stopRemoteSession tears down the late-arriving zombie window.
    expect(stopSpy).toHaveBeenCalledTimes(2);

    store.dispose();
  });

  it("ignores stale rejection after cancellation without polluting error state", async () => {
    const deferred = createDeferred<NativeSessionDescriptor>();
    const { bridge } = createMockBridge({
      startRemoteSession: vi.fn(() => deferred.promise),
    });
    const store = createDesktopStore({ bridge });

    const p1 = store.startConnection(makeRequest("workstation"));
    await store.cancelConnection();

    deferred.reject(new Error("timeout from cancelled attempt"));
    const result = await p1;

    expect(result).toBeNull();
    expect(store.getSnapshot().lastError).toBeNull();
    expect(store.getSnapshot().connection).toBeNull();
  });

  it("handles re-entrant startConnection cleanly without letting attempt 1 clobber or stop attempt 2", async () => {
    const deferredA = createDeferred<NativeSessionDescriptor>();
    const deferredB = createDeferred<NativeSessionDescriptor>();
    const stopSpy = vi.fn(async () => {});
    const startSpy = vi
      .fn<(req: SessionRequest) => Promise<NativeSessionDescriptor>>()
      .mockImplementationOnce(() => deferredA.promise)
      .mockImplementationOnce(() => deferredB.promise);

    const { bridge } = createMockBridge({
      startRemoteSession: startSpy,
      stopRemoteSession: stopSpy,
    });
    const store = createDesktopStore({ bridge });

    const p1 = store.startConnection(makeRequest("device-a"), { attemptId: "att-a" });
    // Re-entrant connect to device-b while device-a is still handshaking.
    const p2 = store.startConnection(makeRequest("device-b"), { attemptId: "att-b" });

    // Wait a microtask so p2's preliminary stopRemoteSession finishes and invokes startRemoteSession(device-b).
    await Promise.resolve();
    await Promise.resolve();
    expect(stopSpy).toHaveBeenCalledTimes(1);
    expect(startSpy).toHaveBeenCalledTimes(2);

    // Attempt A resolves late: must NOT replace device-b and must NOT call stopRemoteSession on device-b!
    deferredA.resolve(makeDescriptor("sess-a", "device-a"));
    expect(await p1).toBeNull();
    expect(stopSpy).toHaveBeenCalledTimes(1);
    expect(store.getSnapshot().connection?.targetDeviceId).toBe("device-b");

    // Attempt B resolves cleanly.
    deferredB.resolve(makeDescriptor("sess-b", "device-b"));
    const descB = await p2;
    expect(descB?.session_id).toBe("sess-b");
    expect(store.getSnapshot().activeSession?.session_id).toBe("sess-b");
    expect(store.getSnapshot().activeSession?.target_device_id).toBe("device-b");

    store.dispose();
  });

  it("releases 100% of listeners on unmount, including dispose racing with async subscription", async () => {
    const subDeferred = createDeferred<() => void>();
    const lateUnlisten = vi.fn();
    const { bridge } = createMockBridge({
      subscribeEngineEvents: vi.fn(() => subDeferred.promise),
    });
    const store = createDesktopStore({ bridge });

    const startPromise = store.start();
    // Unmount/dispose BEFORE subscribeEngineEvents finishes resolving!
    store.dispose();

    subDeferred.resolve(lateUnlisten);
    const stopFn = await startPromise;
    expect(lateUnlisten).toHaveBeenCalledTimes(1);

    // Calling returned stop function is idempotent.
    stopFn();
    expect(lateUnlisten).toHaveBeenCalledTimes(1);
  });

  it("hydrates core state cleanly and records unavailable Wave 2 v3 commands without crashing", async () => {
    const { bridge } = createMockBridge();
    const store = createDesktopStore({ bridge });

    await store.hydrate();
    const snap = store.getSnapshot();
    expect(snap.hydrated).toBe(true);
    expect(snap.loading).toBe(false);
    expect(snap.unavailableCommands).toEqual(
      expect.arrayContaining(["assist_get_identity", "favorite_list", "desktop_prefs_get"])
    );
  });
});

describe("TauriBridge 34+ commands, strict Tauri runtime semantics, and stream negotiation", () => {
  it("freezes all 34 existing Tauri commands and all 10 engine event names", () => {
    expect(EXISTING_TAURI_COMMANDS).toHaveLength(34);
    expect(EXISTING_TAURI_COMMANDS).toContain("confirm_qr_login");
    expect(EXISTING_TAURI_COMMANDS).toContain("send_host_sas");
    expect(EXISTING_TAURI_COMMANDS).toContain("get_active_session");
    expect(EXISTING_TAURI_COMMANDS).toContain("get_host_controlled_state");
    expect(ENGINE_EVENT_NAMES).toHaveLength(10);
    expect(ENGINE_EVENT_NAMES).toContain("linkpulse://host-controlled-state");
  });

  it("invokes confirm_qr_login, send_host_sas, and get_active_session with exact IPC names in Tauri runtime", async () => {
    setTauriWindowMock(true);
    expect(isTauriRuntime()).toBe(true);

    invokeMock
      .mockResolvedValueOnce({ qr_id: "qr-42", status: "confirmed" })
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(makeDescriptor("sess-live", "workstation"));

    const qr = await confirmQrLogin("qr-42");
    expect(qr).toEqual({ qr_id: "qr-42", status: "confirmed" });
    expect(invokeMock).toHaveBeenNthCalledWith(1, "confirm_qr_login", { qrId: "qr-42" });

    await sendHostSas();
    expect(invokeMock).toHaveBeenNthCalledWith(2, "send_host_sas");

    const active = await getActiveSession();
    expect(active?.session_id).toBe("sess-live");
    expect(invokeMock).toHaveBeenNthCalledWith(3, "get_active_session");
  });

  it("never fakes success in Tauri runtime when v3 commands are not yet registered", async () => {
    setTauriWindowMock(true);
    expect(V3_TAURI_COMMANDS.length).toBeGreaterThanOrEqual(30);

    const calls: Array<{ name: string; run: () => Promise<unknown> }> = [
      {
        name: "terminal_open",
        run: () => terminalOpen({ target_device_id: "workstation", cols: 80, rows: 24 }),
      },
      { name: "port_forward_list", run: () => portForwardList("workstation") },
      { name: "clipboard_sync_text", run: () => clipboardSyncText("workstation", "hello") },
      {
        name: "file_transfer_start",
        run: () =>
          fileTransferStart("workstation", {
            transfer_id: "tr-1",
            direction: "upload",
            source_kind: "file_manager",
            local_path: "C:\\a.txt",
            remote_dir: "Downloads",
            conflict_policy: "rename",
          }),
      },
      { name: "assist_create_ticket", run: () => assistCreateTicket() },
      {
        name: "favorite_add",
        run: () =>
          favoriteAdd({
            device_id: "dev-9",
            name: "Partner PC",
            os: "windows",
          }),
      },
      {
        name: "device_remark_set",
        run: () => deviceRemarkSet("dev-9", { remark: "办公机" }),
      },
      {
        name: "desktop_prefs_update",
        run: () => desktopPrefsUpdate({ close_to_tray: false }),
      },
      { name: "client_lock_verify", run: () => clientLockVerify("secret") },
    ];

    for (const entry of calls) {
      invokeMock.mockRejectedValueOnce(`Command ${entry.name} not found`);
      let caught: unknown = null;
      try {
        await entry.run();
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(TauriBridgeError);
      expect(isCommandUnavailableError(caught)).toBe(true);
      expect((caught as TauriBridgeError).command).toBe(entry.name);
    }
  });

  it("cleans up all partially registered listeners if a listener fails during subscribeEngineEvents", async () => {
    setTauriWindowMock(true);
    const createdUnlisteners: Array<ReturnType<typeof vi.fn>> = [];
    listenMock.mockImplementation(async (eventName: string) => {
      if (eventName === "linkpulse://session-status") {
        throw new Error("event registration failed");
      }
      const fn = vi.fn();
      createdUnlisteners.push(fn);
      return fn;
    });

    await expect(
      subscribeEngineEvents({
        onDevicesUpdated: vi.fn(),
        onHostStateUpdated: vi.fn(),
        onConnectionStateChanged: vi.fn(),
      })
    ).rejects.toThrow("event registration failed");

    expect(createdUnlisteners.length).toBe(9);
    for (const fn of createdUnlisteners) {
      expect(fn).toHaveBeenCalledTimes(1);
    }
  });

  it("integrates with React useSyncExternalStore via useDesktopStore and useDesktopSelector", () => {
    const { bridge } = createMockBridge();
    const store = createDesktopStore({ bridge });

    function ProbeComponent() {
      const snap = useDesktopStore(store);
      const runtime = useDesktopSelector((s) => s.runtime, store);
      return createElement("div", null, `${runtime}:${snap.authPolicy}:${snap.devices.length}`);
    }

    const html = renderToStaticMarkup(createElement(ProbeComponent));
    expect(html).toBe("<div>tauri:same_account_preferred:0</div>");
  });

  it("registers all 10 listeners via @tauri-apps/api/event and releases every single one on cleanup", async () => {
    setTauriWindowMock(true);
    const unlisteners = Array.from({ length: 10 }, () => vi.fn());
    let idx = 0;
    listenMock.mockImplementation(async () => unlisteners[idx++]);

    const unsub = await subscribeEngineEvents({
      onDevicesUpdated: vi.fn(),
      onHostStateUpdated: vi.fn(),
      onConnectionStateChanged: vi.fn(),
      onWolExecuted: vi.fn(),
      onSessionStatus: vi.fn(),
      onSessionEnded: vi.fn(),
      onHostRuntimeStatus: vi.fn(),
      onHostControlledState: vi.fn(),
      onHostNotice: vi.fn(),
      onLanPairIncoming: vi.fn(),
    });

    expect(listenMock).toHaveBeenCalledTimes(10);
    const registeredNames = listenMock.mock.calls.map((call) => call[0]);
    expect(registeredNames).toEqual([...ENGINE_EVENT_NAMES]);

    unsub();
    for (const fn of unlisteners) {
      expect(fn).toHaveBeenCalledTimes(1);
    }

    // Idempotent second cleanup call does not double-invoke.
    unsub();
    for (const fn of unlisteners) {
      expect(fn).toHaveBeenCalledTimes(1);
    }
  });

  it("buildSessionRequest enforces least-privilege permissions and virtual display clamping", () => {
    const macDevice: DeviceInfo = {
      device_id: "mac-1",
      name: "MacBook",
      os: "macos",
      os_version: "macOS Tahoe",
      status: "online",
      latency_ms: 4,
      connection_label: "4ms",
      display_label: "3024x1964",
      codec_label: "HEVC",
      capabilities: {
        os: "macos",
        max_resolution: "3024x1964",
        max_fps: 60,
        codecs: ["hevc", "h264"],
        chroma_444: false,
        virtual_display: false,
      },
      candidates: [],
    };

    const req = buildSessionRequest(macDevice, {
      quality: "original",
      viewOnly: true,
      virtualDisplay: true,
      display: { logicalWidth: 1920, logicalHeight: 1080, devicePixelRatio: 1 },
    });

    expect(req.virtual_display).toBe(false);
    expect(req.view_only).toBe(true);
    expect(req.requested_permissions?.view).toBe(true);
    expect(req.requested_permissions?.input).toBe(false);
    expect(req.requested_permissions?.tools).toEqual(TOOL_PERMISSION_NONE);
  });

  it("retains redeemed AssistRedeemResponse and forwards session_grant/assist_id into connection state and bridge (C12)", async () => {
    const assistGrant = makeGrant({
      session_id: "sess-assist-9001",
      target_device_id: "partner-host-9",
      token: "lpg_redeemed_assist_secret_token",
      controller_spki_sha256: "spki-controller-local",
      allowed_permissions: {
        view: true,
        input: false,
        tools: { ...TOOL_PERMISSION_NONE, file_download: true },
      },
    });
    const redeemResp: AssistRedeemResponse = {
      assist_id: "assist-ticket-777",
      target_device_id: "partner-host-9",
      target_spki_sha256: "spki-target-partner-9",
      grant: assistGrant,
    };
    const redeemReq: AssistRedeemRequest = {
      nine_digit_code: "641730578",
      temp_code: "K7M9P2",
      controller_device_id: "local-ctrl-1",
      controller_spki_sha256: "spki-controller-local",
      controller_name: "LinkPulse Desktop",
    };

    const startRemoteSpy = vi.fn(async (req: SessionRequest) =>
      makeDescriptor(assistGrant.session_id, req.target_device_id)
    );
    const { bridge } = createMockBridge({
      assistRedeem: vi.fn(async () => redeemResp),
      startRemoteSession: startRemoteSpy,
    });
    const store = createDesktopStore({ bridge });

    const { redeem, session } = await store.connectViaAssistCode(redeemReq, {
      attemptId: "att-assist-1",
    });

    expect(redeem).toEqual(redeemResp);
    expect(session?.session_id).toBe("sess-assist-9001");

    const snap = store.getSnapshot();
    expect(snap.redeemedAssist?.assist_id).toBe("assist-ticket-777");
    expect(snap.redeemedAssist?.target_spki_sha256).toBe("spki-target-partner-9");
    expect(snap.redeemedAssist?.grant.session_id).toBe("sess-assist-9001");
    expect(snap.redeemedAssist?.grant.token).toBe("lpg_redeemed_assist_secret_token");
    expect(snap.activeGrant).toEqual(assistGrant);
    expect(snap.connection?.sessionId).toBe("sess-assist-9001");
    expect(snap.connection?.viewOnly).toBe(true);

    // Must forward redeemed grant & assist metadata directly to bridge.startRemoteSession!
    expect(startRemoteSpy).toHaveBeenCalledTimes(1);
    expect(startRemoteSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        target_device_id: "partner-host-9",
        view_only: true,
      }),
      {
        sessionGrant: assistGrant,
        assistId: "assist-ticket-777",
        targetSpkiSha256: "spki-target-partner-9",
      }
    );

    // Also verify tauriBridge.assistRedeem + startRemoteSession forwards session_grant/assist_id over IPC without altering command names.
    setTauriWindowMock(true);
    invokeMock
      .mockResolvedValueOnce(redeemResp)
      .mockResolvedValueOnce(makeDescriptor("sess-assist-9001", "partner-host-9"));

    const ipcRedeem = await assistRedeem(redeemReq);
    expect(ipcRedeem.assist_id).toBe("assist-ticket-777");

    await startRemoteSession(makeRequest("partner-host-9", true), {
      sessionGrant: ipcRedeem.grant,
    });
    expect(invokeMock).toHaveBeenNthCalledWith(
      2,
      "start_remote_session",
      expect.objectContaining({
        request: expect.objectContaining({ target_device_id: "partner-host-9" }),
        session_grant: assistGrant,
        grant_session_id: "sess-assist-9001",
        grant_token: "lpg_redeemed_assist_secret_token",
        assist_id: "assist-ticket-777",
        target_spki_sha256: "spki-target-partner-9",
      })
    );

    store.dispose();
  });

  it("forces fail-closed clientLock state when backend IPC rejects with lock or corrupted-lock error (C16)", async () => {
    const corruptedErr =
      "客户端锁定状态文件损坏，已按安全策略保持锁定，请先修复或重置本地锁定状态";
    expect(isClientLockedError(corruptedErr)).toBe(true);
    expect(isClientLockCorruptedError(corruptedErr)).toBe(true);

    const { bridge } = createMockBridge({
      startRemoteSession: vi.fn(async () => {
        throw new TauriBridgeError("start_remote_session", "client_locked", corruptedErr);
      }),
    });
    const store = createDesktopStore({ bridge });

    await expect(store.startConnection(makeRequest("workstation"))).rejects.toThrow(
      "已按安全策略保持锁定"
    );

    const snap = store.getSnapshot();
    expect(snap.clientLock?.locked).toBe(true);
    expect(snap.clientLock?.corrupted).toBe(true);
    expect(snap.lastError).toContain("锁定状态文件损坏");
    expect(snap.notices[0]?.tone).toBe("error");

    store.dispose();
  });
});

describe("DesktopStore C15 account isolation, immediate clear on identity change, and stale response rejection", () => {
  function makeAuthState(
    userId: string | null,
    serverUrl = DEFAULT_SERVER_URL
  ): AuthSessionState {
    if (!userId) {
      return {
        authenticated: false,
        server_url: serverUrl,
        user: null,
        connection_state: "disconnected",
      };
    }
    return {
      authenticated: true,
      server_url: serverUrl,
      user: {
        user_id: userId,
        account: `${userId}@example.com`,
        display_name: `User ${userId}`,
      },
      connection_state: "connected",
    };
  }

  function makeAuthResponse(userId: string): AuthResponse {
    return {
      access_token: `token-${userId}`,
      expires_at: "2027-01-01T00:00:00.000Z",
      user: {
        user_id: userId,
        account: `${userId}@example.com`,
        display_name: `User ${userId}`,
      },
    };
  }

  function makeDevice(deviceId: string, name: string): DeviceInfo {
    return {
      device_id: deviceId,
      name,
      os: "windows",
      os_version: "Windows 11",
      status: "online",
      latency_ms: 5,
      connection_label: "5ms · 直连",
      display_label: "1920x1080",
      codec_label: "HEVC",
      capabilities: {
        os: "windows",
        max_resolution: "1920x1080",
        max_fps: 60,
        codecs: ["hevc", "h264"],
        chroma_444: false,
        virtual_display: false,
      },
      candidates: [],
    };
  }

  function makeFavorite(deviceId: string, name: string, remark: string): PartnerFavorite {
    return {
      device_id: deviceId,
      nine_digit_code: "123456789",
      name,
      remark,
      os: "windows",
      added_at: "2026-12-27T00:00:00.000Z",
    };
  }

  it("derives stable server-scoped account identity keys and ignores connection_state churn", () => {
    expect(deriveAccountIdentityKey(makeAuthState(null))).toBeNull();
    expect(
      deriveAccountIdentityKey({
        authenticated: false,
        server_url: DEFAULT_SERVER_URL,
        user: { user_id: "alice", account: "alice@example.com", display_name: "Alice" },
        connection_state: "disconnected",
      })
    ).toBeNull();

    const keyA1 = deriveAccountIdentityKey(makeAuthState("alice", "https://ctrl.example.com/"));
    const keyA2 = deriveAccountIdentityKey({
      ...makeAuthState("alice", "https://ctrl.example.com"),
      connection_state: "reconnecting",
    });
    const keyB = deriveAccountIdentityKey(makeAuthState("bob", "https://ctrl.example.com"));
    const keyOtherServer = deriveAccountIdentityKey(
      makeAuthState("alice", "https://other.example.com")
    );

    expect(keyA1).toBe("https://ctrl.example.com::alice");
    expect(keyA1).toBe(keyA2);
    expect(keyA1).not.toBe(keyB);
    expect(keyA1).not.toBe(keyOtherServer);
  });

  it("immediately clears Account A favorites, remarks, devices, and redeemedAssist on Account A -> Account B switch even when Account B refreshes reject (C15)", async () => {
    let currentAuth = makeAuthState("alice");
    const favA = makeFavorite("partner-a", "Alice Partner", "Alice 收藏备注");
    const devA = makeDevice("dev-a", "Alice Workstation");
    const assistIdentityA: AssistDeviceIdentity = {
      device_id: "local-1",
      nine_digit_code: "111222333",
      spki_sha256: "spki-local",
      allow_assist: true,
      code_mode: "temporary",
    };
    const sameAccountHostA: TrustedHostRecord = {
      device_id: "dev-a",
      name: "Alice Workstation",
      os: "windows",
      spki_sha256: "spki-a",
      origin: "same_account",
      account_id: "alice",
      trusted_at: "2026-12-27T00:00:00.000Z",
    };
    const lanHost: TrustedHostRecord = {
      device_id: "dev-lan",
      name: "LAN Studio",
      os: "macos",
      spki_sha256: "spki-lan",
      origin: "lan_interactive",
      account_id: null,
      trusted_at: "2026-12-27T00:00:00.000Z",
    };

    let seenClearedBeforeFavFetch = false;
    let seenClearedBeforeRemarkFetch = false;

    const favoriteListMock = vi.fn(async () => [favA]);
    const remarkListMock = vi.fn(async (): Promise<Record<string, string>> => ({
      "dev-a": "Alice 的主力机",
    }));
    const fetchDevicesMock = vi.fn(async () => [devA]);
    const assistIdentityMock = vi.fn(async () => assistIdentityA);

    const { bridge } = createMockBridge({
      fetchAuthState: vi.fn(async () => currentAuth),
      fetchDevices: fetchDevicesMock,
      listTrustedHosts: vi.fn(async () => [sameAccountHostA, lanHost]),
      favoriteList: favoriteListMock,
      deviceRemarkList: remarkListMock,
      assistGetIdentity: assistIdentityMock,
    });

    const store = createDesktopStore({ bridge });
    await store.hydrate();

    // Populate Account A redeemed assist & grant as well.
    store.setRedeemedAssist({
      assist_id: "assist-a-1",
      target_device_id: "partner-a",
      target_spki_sha256: "spki-partner-a",
      grant: makeGrant({ session_id: "sess-a-1", target_device_id: "partner-a" }),
    });

    expect(store.getAccountGeneration()).toBe(1);
    expect(store.getSnapshot().favorites).toEqual([favA]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-a": "Alice 的主力机" });
    expect(store.getSnapshot().devices).toEqual([devA]);
    expect(store.getSnapshot().redeemedAssist?.assist_id).toBe("assist-a-1");
    expect(store.getSnapshot().activeGrant?.session_id).toBe("sess-a-1");

    // Now switch backend auth to Account B, and make Account B's favorites/remarks/assist fetches REJECT!
    currentAuth = makeAuthState("bob");
    favoriteListMock.mockImplementationOnce(async () => {
      const snapDuringFetch = store.getSnapshot();
      seenClearedBeforeFavFetch =
        snapDuringFetch.favorites.length === 0 &&
        Object.keys(snapDuringFetch.deviceRemarks).length === 0 &&
        snapDuringFetch.redeemedAssist === null &&
        snapDuringFetch.activeGrant === null &&
        snapDuringFetch.assistIdentity === null &&
        snapDuringFetch.trustedHosts.every((h) => h.origin !== "same_account");
      throw new Error("Account B favorite_list storage I/O error");
    });
    remarkListMock.mockImplementationOnce(async () => {
      const snapDuringFetch = store.getSnapshot();
      seenClearedBeforeRemarkFetch =
        snapDuringFetch.favorites.length === 0 &&
        Object.keys(snapDuringFetch.deviceRemarks).length === 0;
      throw new Error("Account B device_remark_list storage I/O error");
    });
    assistIdentityMock.mockRejectedValueOnce(new Error("Account B assist identity unavailable"));
    fetchDevicesMock.mockResolvedValueOnce([]);

    await store.hydrate();

    // Account-bound state MUST have been cleared synchronously BEFORE Account B's fetches were issued!
    expect(seenClearedBeforeFavFetch).toBe(true);
    expect(seenClearedBeforeRemarkFetch).toBe(true);

    // Even though Account B's refreshes rejected, Account A's data MUST NEVER be retained!
    const snapB = store.getSnapshot();
    expect(store.getAccountGeneration()).toBe(2);
    expect(snapB.auth.user?.user_id).toBe("bob");
    expect(snapB.favorites).toEqual([]);
    expect(snapB.deviceRemarks).toEqual({});
    expect(snapB.redeemedAssist).toBeNull();
    expect(snapB.activeGrant).toBeNull();
    expect(snapB.assistIdentity).toBeNull();
    expect(snapB.devices).toEqual([]);

    // Also verify switching to Account C when core fetchDevices throws still leaves previous data cleared!
    // First populate Account B with data so we can prove B -> C clears immediately even on core hydrate throw.
    favoriteListMock.mockResolvedValueOnce([makeFavorite("partner-b", "Bob Partner", "Bob 收藏")]);
    remarkListMock.mockResolvedValueOnce({ "dev-b": "Bob PC" });
    fetchDevicesMock.mockResolvedValueOnce([makeDevice("dev-b", "Bob PC")]);
    await store.hydrate();
    expect(store.getSnapshot().favorites).toHaveLength(1);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-b": "Bob PC" });

    currentAuth = makeAuthState("carol");
    fetchDevicesMock.mockRejectedValueOnce(new Error("503 control server unreachable"));
    await expect(store.hydrate()).rejects.toThrow("503 control server unreachable");

    const snapC = store.getSnapshot();
    expect(store.getAccountGeneration()).toBe(3);
    expect(snapC.auth.user?.user_id).toBe("carol");
    expect(snapC.favorites).toEqual([]);
    expect(snapC.deviceRemarks).toEqual({});
    expect(snapC.devices).toEqual([]);
    expect(snapC.redeemedAssist).toBeNull();

    store.dispose();
  });

  it("immediately clears account-bound state on logoutAccount and loginAccount switch even when subsequent refreshes reject (C15)", async () => {
    const favA = makeFavorite("partner-a", "Alice Partner", "Alice 备注");
    const devA = makeDevice("dev-a", "Alice Mac");

    const favoriteListMock = vi.fn(async () => [favA]);
    const remarkListMock = vi.fn(async (): Promise<Record<string, string>> => ({
      "dev-a": "Alice 的 Mac",
    }));
    const refreshDevicesMock = vi.fn(async () => [devA]);

    const { bridge } = createMockBridge({
      fetchAuthState: vi.fn(async () => makeAuthState("alice")),
      fetchDevices: vi.fn(async () => [devA]),
      refreshDevices: refreshDevicesMock,
      favoriteList: favoriteListMock,
      deviceRemarkList: remarkListMock,
      logoutAccount: vi.fn(async () => {}),
      loginAccount: vi.fn(async (account: string) =>
        makeAuthResponse(account.startsWith("bob") ? "bob" : "alice")
      ),
    });

    const store = createDesktopStore({ bridge });
    await store.hydrate();
    store.setRedeemedAssist({
      assist_id: "assist-alice",
      target_device_id: "partner-a",
      target_spki_sha256: "spki-a",
      grant: makeGrant({ session_id: "sess-alice", target_device_id: "partner-a" }),
    });

    expect(store.getSnapshot().favorites).toEqual([favA]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-a": "Alice 的 Mac" });
    expect(store.getSnapshot().redeemedAssist?.assist_id).toBe("assist-alice");

    // Logout while all offline-scope refreshes REJECT: state must be cleared synchronously beforehand!
    let clearedBeforeLogoutRefresh = false;
    favoriteListMock.mockImplementationOnce(async () => {
      const snap = store.getSnapshot();
      clearedBeforeLogoutRefresh =
        !snap.auth.authenticated &&
        snap.favorites.length === 0 &&
        Object.keys(snap.deviceRemarks).length === 0 &&
        snap.devices.length === 0 &&
        snap.redeemedAssist === null &&
        snap.activeGrant === null;
      throw new Error("offline favorite_list failed");
    });
    remarkListMock.mockRejectedValueOnce(new Error("offline remark_list failed"));
    refreshDevicesMock.mockRejectedValueOnce(new Error("offline refresh_devices failed"));

    await store.logoutAccount();

    expect(clearedBeforeLogoutRefresh).toBe(true);
    expect(store.getSnapshot().auth.authenticated).toBe(false);
    expect(store.getSnapshot().favorites).toEqual([]);
    expect(store.getSnapshot().deviceRemarks).toEqual({});
    expect(store.getSnapshot().devices).toEqual([]);
    expect(store.getSnapshot().redeemedAssist).toBeNull();
    expect(store.getSnapshot().activeGrant).toBeNull();
    expect(getLastRedeemedAssist()).toBeNull();

    // Login as Alice, populate state, then directly loginAccount as Bob with failing refreshes.
    favoriteListMock.mockResolvedValueOnce([favA]);
    remarkListMock.mockResolvedValueOnce({ "dev-a": "Alice PC" });
    refreshDevicesMock.mockResolvedValueOnce([devA]);
    await store.loginAccount("alice@example.com", "pw");
    expect(store.getSnapshot().favorites).toEqual([favA]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-a": "Alice PC" });

    favoriteListMock.mockRejectedValueOnce(new Error("Bob favorite_list rejected"));
    remarkListMock.mockRejectedValueOnce(new Error("Bob device_remark_list rejected"));
    refreshDevicesMock.mockRejectedValueOnce(new Error("Bob refresh_devices rejected"));

    await store.loginAccount("bob@example.com", "pw");

    expect(store.getSnapshot().auth.user?.user_id).toBe("bob");
    expect(store.getSnapshot().favorites).toEqual([]);
    expect(store.getSnapshot().deviceRemarks).toEqual({});
    expect(store.getSnapshot().devices).toEqual([]);

    store.dispose();
  });

  it("silently discards delayed in-flight Account A responses (favorites, remarks, devices, assist) arriving after switching to Account B (C15)", async () => {
    const favA = makeFavorite("partner-a", "Alice Partner", "Alice 收藏");
    const favB = makeFavorite("partner-b", "Bob Partner", "Bob 收藏");
    const devA = makeDevice("dev-a", "Alice Host");
    const devB = makeDevice("dev-b", "Bob Host");

    const deferredFavA = createDeferred<PartnerFavorite[]>();
    const deferredRemarkA = createDeferred<Record<string, string>>();
    const deferredDevA = createDeferred<DeviceInfo[]>();
    const deferredAssistA = createDeferred<AssistRedeemResponse>();

    const favoriteListMock = vi
      .fn<() => Promise<PartnerFavorite[]>>()
      .mockResolvedValueOnce([favA]) // Initial Account A hydrate
      .mockImplementationOnce(() => deferredFavA.promise) // In-flight Account A refresh
      .mockResolvedValueOnce([favB]); // Account B refresh

    const remarkListMock = vi
      .fn<() => Promise<Record<string, string>>>()
      .mockResolvedValueOnce({ "dev-a": "Alice 初始备注" })
      .mockImplementationOnce(() => deferredRemarkA.promise)
      .mockResolvedValueOnce({ "dev-b": "Bob 备注" });

    const refreshDevicesMock = vi
      .fn<() => Promise<DeviceInfo[]>>()
      .mockImplementationOnce(() => deferredDevA.promise)
      .mockResolvedValueOnce([devB]);

    const { bridge } = createMockBridge({
      fetchAuthState: vi.fn(async () => makeAuthState("alice")),
      fetchDevices: vi.fn(async () => [devA]),
      refreshDevices: refreshDevicesMock,
      favoriteList: favoriteListMock,
      deviceRemarkList: remarkListMock,
      assistRedeem: vi.fn(() => deferredAssistA.promise),
    });

    const store = createDesktopStore({ bridge });
    await store.hydrate();
    const genA = store.getAccountGeneration();
    expect(genA).toBe(1);

    // Kick off in-flight Account A requests (all still pending!).
    const staleFavPromise = store.refreshPartnerFavorites();
    const staleRemarkPromise = store.refreshDeviceRemarks();
    const staleDevPromise = store.refreshDevices();
    const staleAssistPromise = store.redeemAssistCode({
      nine_digit_code: "111222333",
      temp_code: "ABC123",
      controller_device_id: "ctrl-a",
      controller_spki_sha256: "spki-ctrl-a",
      controller_name: "Alice Client",
    });

    // Switch to Account B BEFORE Account A's requests settle.
    expect(store.setAuthState(makeAuthState("bob"))).toBe(true);
    expect(store.getAccountGeneration()).toBe(genA + 1);
    expect(store.getSnapshot().favorites).toEqual([]);
    expect(store.getSnapshot().deviceRemarks).toEqual({});
    expect(store.getSnapshot().devices).toEqual([]);

    // Account B loads its own data cleanly.
    await Promise.all([
      store.refreshPartnerFavorites(),
      store.refreshDeviceRemarks(),
      store.refreshDevices(),
    ]);
    const snapBeforeStaleResolve = store.getSnapshot();
    expect(snapBeforeStaleResolve.favorites).toEqual([favB]);
    expect(snapBeforeStaleResolve.deviceRemarks).toEqual({ "dev-b": "Bob 备注" });
    expect(snapBeforeStaleResolve.devices).toEqual([devB]);

    const notifySpy = vi.fn();
    const unsub = store.subscribe(notifySpy);

    // Now ALL delayed Account A responses arrive!
    deferredFavA.resolve([makeFavorite("partner-a-late", "Stale Alice", "迟到的 Alice 收藏")]);
    deferredRemarkA.resolve({ "dev-a": "迟到的 Alice 备注" });
    deferredDevA.resolve([makeDevice("dev-a-late", "Stale Alice Host")]);
    deferredAssistA.resolve({
      assist_id: "assist-stale-a",
      target_device_id: "partner-a",
      target_spki_sha256: "spki-stale-a",
      grant: makeGrant({ session_id: "sess-stale-a", target_device_id: "partner-a" }),
    });

    await Promise.all([staleFavPromise, staleRemarkPromise, staleDevPromise]);
    await expect(staleAssistPromise).rejects.toThrow("已丢弃过期的远程协助授权");

    // Zero mutations to Account B's snapshot!
    expect(notifySpy).not.toHaveBeenCalled();
    expect(store.getSnapshot()).toBe(snapBeforeStaleResolve);
    expect(store.getSnapshot().favorites).toEqual([favB]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-b": "Bob 备注" });
    expect(store.getSnapshot().devices).toEqual([devB]);
    expect(store.getSnapshot().redeemedAssist).toBeNull();
    expect(store.getSnapshot().activeGrant).toBeNull();

    unsub();
    store.dispose();
  });

  it("discards a slow in-flight Account A hydrate() (both Phase 1 auth and Phase 2 v3 queries) after switching to Account B (C15)", async () => {
    const favA = makeFavorite("partner-a", "Alice Partner", "Alice 收藏");
    const favB = makeFavorite("partner-b", "Bob Partner", "Bob 收藏");
    const devA = makeDevice("dev-a", "Alice PC");
    const devB = makeDevice("dev-b", "Bob PC");

    const favHydrateAStarted = createDeferred<void>();
    const deferredFavHydrateA = createDeferred<PartnerFavorite[]>();
    const deferredRemarkHydrateA = createDeferred<Record<string, string>>();
    const deferredAuthSlow = createDeferred<AuthSessionState>();

    let authCall = 0;
    const fetchAuthStateMock = vi.fn(async () => {
      authCall += 1;
      if (authCall === 1) return makeAuthState("alice"); // Slow Phase-2 hydrate #1
      if (authCall === 2) return makeAuthState("bob"); // Fast Account B hydrate #2
      return deferredAuthSlow.promise; // Slow Phase-1 hydrate #3
    });

    let favCall = 0;
    const favoriteListMock = vi.fn(async () => {
      favCall += 1;
      if (favCall === 1) {
        favHydrateAStarted.resolve();
        return deferredFavHydrateA.promise;
      }
      return [favB];
    });

    let remarkCall = 0;
    const remarkListMock = vi.fn(async (): Promise<Record<string, string>> => {
      remarkCall += 1;
      if (remarkCall === 1) return deferredRemarkHydrateA.promise;
      return { "dev-b": "Bob 设备备注" };
    });

    let devCall = 0;
    const fetchDevicesMock = vi.fn(async () => {
      devCall += 1;
      return devCall === 1 ? [devA] : [devB];
    });

    const { bridge } = createMockBridge({
      fetchAuthState: fetchAuthStateMock,
      fetchDevices: fetchDevicesMock,
      favoriteList: favoriteListMock,
      deviceRemarkList: remarkListMock,
    });

    const store = createDesktopStore({ bridge });

    // Start Account A hydrate #1 and deterministically wait until it enters Phase 2 (favoriteList).
    const hydrateA = store.hydrate();
    await favHydrateAStarted.promise;

    // While hydrate #1 is in flight, switch to Account B and finish hydrate #2.
    await store.hydrate();
    expect(store.getSnapshot().auth.user?.user_id).toBe("bob");
    expect(store.getSnapshot().favorites).toEqual([favB]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-b": "Bob 设备备注" });
    expect(store.getSnapshot().devices).toEqual([devB]);
    expect(store.getSnapshot().loading).toBe(false);

    // Delayed Phase 2 resolution from Account A hydrate #1 must be silently discarded!
    deferredFavHydrateA.resolve([favA]);
    deferredRemarkHydrateA.resolve({ "dev-a": "迟到的 Alice 备注" });
    await hydrateA;

    expect(store.getSnapshot().auth.user?.user_id).toBe("bob");
    expect(store.getSnapshot().favorites).toEqual([favB]);
    expect(store.getSnapshot().deviceRemarks).toEqual({ "dev-b": "Bob 设备备注" });
    expect(store.getSnapshot().devices).toEqual([devB]);

    // Also test slow Phase 1 fetchAuthState superseded by setAuthState(Account C) -> stale authA discarded!
    const slowHydrate = store.hydrate();
    store.setAuthState(makeAuthState("carol"));
    expect(store.getSnapshot().auth.user?.user_id).toBe("carol");
    expect(store.getSnapshot().favorites).toEqual([]);
    expect(store.getSnapshot().deviceRemarks).toEqual({});

    deferredAuthSlow.resolve(makeAuthState("alice"));
    await slowHydrate;

    expect(store.getSnapshot().auth.user?.user_id).toBe("carol");
    expect(store.getSnapshot().favorites).toEqual([]);
    expect(store.getSnapshot().deviceRemarks).toEqual({});
    expect(store.getSnapshot().loading).toBe(false);

    store.dispose();
  });
});

describe("C03 host-side explicit tool consent (respond_lan_pair & desktop_prefs_update)", () => {
  it("defaults respondLanPair toolPermission to TOOL_PERMISSION_NONE, forwards explicit toggled tools, and forces none on reject", async () => {
    setTauriWindowMock(true);
    invokeMock.mockResolvedValue(undefined);

    // 1. Omitted toolPermission -> strictly TOOL_PERMISSION_NONE (least-privilege default).
    await respondLanPair("req-default-1", { action: "approve_full_control" });
    expect(invokeMock).toHaveBeenNthCalledWith(1, "respond_lan_pair", {
      requestId: "req-default-1",
      decision: { action: "approve_full_control" },
      toolPermission: TOOL_PERMISSION_NONE,
      tool_permission: TOOL_PERMISSION_NONE,
    });

    // 2. Explicit toggled subset -> forwarded verbatim to respond_lan_pair.
    const explicitTools: ToolPermission = {
      ...TOOL_PERMISSION_NONE,
      clipboard_read: true,
      file_upload: true,
      terminal: true,
    };
    await respondLanPair("req-explicit-2", { action: "approve_view_only" }, explicitTools);
    expect(invokeMock).toHaveBeenNthCalledWith(2, "respond_lan_pair", {
      requestId: "req-explicit-2",
      decision: { action: "approve_view_only" },
      toolPermission: explicitTools,
      tool_permission: explicitTools,
    });

    // 3. Reject decision -> always forces TOOL_PERMISSION_NONE even if caller passed enabled flags.
    await respondLanPair("req-reject-3", { action: "reject" }, TOOL_PERMISSION_ALL);
    expect(invokeMock).toHaveBeenNthCalledWith(3, "respond_lan_pair", {
      requestId: "req-reject-3",
      decision: { action: "reject" },
      toolPermission: TOOL_PERMISSION_NONE,
      tool_permission: TOOL_PERMISSION_NONE,
    });
  });

  it("propagates explicit tool consent through DesktopStore.respondToIncomingLanPair and updates controllerToolConsent", async () => {
    const respondSpy = vi.fn(async () => {});
    const { bridge, getHandlers } = createMockBridge({
      respondLanPair: respondSpy,
    });
    const store = createDesktopStore({ bridge });
    await store.start();
    const handlers = getHandlers();

    const spki = "SPKI-AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    handlers.onLanPairIncoming?.({
      request_id: "pair-req-42",
      client_device_id: "mac-ctrl-1",
      client_name: "MacBook Pro",
      client_os: "macos",
      client_spki_sha256: spki,
      sas_code: "619402",
      requested_permission: "full_control",
      expires_at: "2027-01-01T00:00:00.000Z",
    });

    const chosenTools: ToolPermission = {
      ...TOOL_PERMISSION_NONE,
      clipboard_write: true,
      file_download: true,
      port_mapping: true,
    };
    await store.respondToIncomingLanPair(
      "pair-req-42",
      { action: "approve_full_control" },
      chosenTools
    );

    expect(respondSpy).toHaveBeenCalledWith(
      "pair-req-42",
      { action: "approve_full_control" },
      chosenTools
    );
    expect(store.getSnapshot().incomingLanPair).toBeNull();
    expect(store.getSnapshot().controllerToolConsent[spki.toLowerCase()]).toEqual(chosenTools);

    // Rejecting a subsequent request clears cached consent and forces TOOL_PERMISSION_NONE.
    handlers.onLanPairIncoming?.({
      request_id: "pair-req-43",
      client_device_id: "mac-ctrl-1",
      client_name: "MacBook Pro",
      client_os: "macos",
      client_spki_sha256: spki,
      sas_code: "837120",
      requested_permission: "full_control",
      expires_at: "2027-01-01T00:00:00.000Z",
    });
    await store.respondToIncomingLanPair("pair-req-43", { action: "reject" }, TOOL_PERMISSION_ALL);
    expect(respondSpy).toHaveBeenLastCalledWith(
      "pair-req-43",
      { action: "reject" },
      TOOL_PERMISSION_NONE
    );
    expect(store.getSnapshot().controllerToolConsent[spki.toLowerCase()]).toBeUndefined();

    store.dispose();
  });

  it("updates controller_tool_consent via desktop_prefs_update matching Rust ControllerToolConsentPatch", async () => {
    setTauriWindowMock(true);
    const spki = "spki-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    const tools: ToolPermission = {
      ...TOOL_PERMISSION_NONE,
      clipboard_read: true,
      file_upload: true,
      port_mapping: true,
    };
    const fakePrefs = {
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
    invokeMock.mockResolvedValueOnce(fakePrefs);

    await desktopPrefsUpdate({
      controller_tool_consent: {
        controller_spki_sha256: spki,
        tools,
      },
    });
    expect(invokeMock).toHaveBeenCalledWith("desktop_prefs_update", {
      patch: {
        controller_tool_consent: {
          controller_spki_sha256: spki,
          tools,
        },
      },
    });

    // Store helper normalizes SPKI, calls bridge.desktopPrefsUpdate, and stores consent.
    const updatePrefsSpy = vi.fn(async () => fakePrefs);
    const { bridge } = createMockBridge({
      desktopPrefsUpdate: updatePrefsSpy,
    });
    const store = createDesktopStore({ bridge });

    await store.updateControllerToolConsent(spki.toUpperCase(), tools);
    expect(updatePrefsSpy).toHaveBeenCalledWith({
      controller_tool_consent: {
        controller_spki_sha256: spki,
        tools,
      },
    });
    expect(store.getSnapshot().controllerToolConsent[spki]).toEqual(tools);

    // Rejects blank SPKI fail-closed without calling IPC.
    await expect(store.updateControllerToolConsent("   ", tools)).rejects.toThrow("SPKI");
    expect(updatePrefsSpy).toHaveBeenCalledTimes(1);

    store.dispose();
  });

  it("hydrates persisted TrustStore controllerToolConsent from desktop_prefs_get on restart (C03/F4)", async () => {
    const spki =
      "spki-abababababababababababababababababababababababababababababababab";
    const persistedTools: ToolPermission = {
      clipboard_read: true,
      clipboard_write: false,
      file_upload: true,
      file_download: false,
      terminal: true,
      port_mapping: false,
    };
    const hydratedPrefs = {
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
      controller_tool_permissions: {
        [spki.toUpperCase()]: persistedTools,
      },
    };

    const { bridge } = createMockBridge({
      desktopPrefsGet: vi.fn(async () => hydratedPrefs),
    });
    const store = createDesktopStore({ bridge });
    await store.hydrate();

    expect(store.getSnapshot().controllerToolConsent[spki]).toEqual(persistedTools);
    store.dispose();
  });
});

describe("C12 assist redeem controller SPKI isolation (never substituting host_spki_sha256)", () => {
  it("never passes hostRuntimeStatus.host_spki_sha256 as controller_spki_sha256 to assist_redeem IPC in Tauri runtime", async () => {
    setTauriWindowMock(true);

    const localHostSpki =
      "spki-local-host-engine-deadbeef00112233445566778899aabbccddeeff00112233";
    const authoritativeClientSpki =
      "spki-client-identity-1234567890abcdef1234567890abcdef1234567890abcdef";
    const remoteTargetSpki =
      "spki-remote-target-fedcba9876543210fedcba9876543210fedcba9876543210fedc";

    const assistGrant = makeGrant({
      session_id: "sess-c12-tauri-1",
      target_device_id: "partner-host-c12",
      token: "lpg_c12_tauri_token",
      controller_spki_sha256: authoritativeClientSpki,
      allowed_permissions: {
        view: true,
        input: true,
        tools: { ...TOOL_PERMISSION_NONE, clipboard_read: true },
      },
    });
    const redeemResp: AssistRedeemResponse = {
      assist_id: "assist-c12-1",
      target_device_id: "partner-host-c12",
      target_spki_sha256: remoteTargetSpki,
      grant: assistGrant,
    };

    const startRemoteSpy = vi.fn(async (req: SessionRequest) =>
      makeDescriptor(assistGrant.session_id, req.target_device_id)
    );
    const { bridge } = createMockBridge({
      fetchHostStatus: vi.fn(async (): Promise<HostRuntimeStatus> => ({
        contract_version: 1,
        support_level: "full_host",
        allow_remote: true,
        engine_installed: true,
        engine_running: true,
        view_only_enforced: false,
        active_sessions: 0,
        host_spki_sha256: localHostSpki,
        degradation: null,
        missing_permissions: [],
        capabilities: makeHostCaps(),
        summary: "ready",
        updated_at: "2026-12-28T00:00:00.000Z",
      })),
      assistRedeem,
      startRemoteSession: startRemoteSpy,
    });

    const store = createDesktopStore({ bridge });
    await store.hydrate();
    expect(store.getSnapshot().hostRuntimeStatus?.host_spki_sha256).toBe(localHostSpki);

    invokeMock.mockResolvedValueOnce(redeemResp);

    const { redeem, session } = await store.connectViaAssistCode(
      {
        nine_digit_code: "641730578",
        temp_code: "K7M9P2",
        controller_device_id: "local-ctrl-c12",
        controller_spki_sha256: "",
        controller_name: "LinkPulse Desktop",
      },
      { attemptId: "att-c12-1" }
    );

    expect(redeem).toEqual(redeemResp);
    expect(session?.session_id).toBe("sess-c12-tauri-1");

    // Verify assist_redeem IPC received empty controller_spki_sha256 (NEVER localHostSpki or preview SPKI).
    expect(invokeMock).toHaveBeenCalledTimes(1);
    const [ipcCmd, ipcArgs] = invokeMock.mock.calls[0] as [
      string,
      { request: AssistRedeemRequest },
    ];
    expect(ipcCmd).toBe("assist_redeem");
    expect(ipcArgs.request.controller_spki_sha256).toBe("");
    expect(ipcArgs.request.controller_spki_sha256).not.toBe(localHostSpki);
    expect(ipcArgs.request.controller_spki_sha256).not.toBe(PREVIEW_CONTROLLER_SPKI_SHA256);

    // Verify follow-up startRemoteSession adopts authoritative backend controller_spki_sha256 from grant.
    expect(startRemoteSpy).toHaveBeenCalledTimes(1);
    expect(startRemoteSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        target_device_id: "partner-host-c12",
        controller_spki_sha256: authoritativeClientSpki,
      }),
      expect.objectContaining({
        sessionGrant: assistGrant,
        assistId: "assist-c12-1",
        targetSpkiSha256: remoteTargetSpki,
      })
    );
    expect(startRemoteSpy.mock.calls[0]?.[0].controller_spki_sha256).not.toBe(localHostSpki);

    store.dispose();
  });

  it("fills deterministic PREVIEW_CONTROLLER_SPKI_SHA256 distinct from host_spki_sha256 in browser-preview assistRedeem fallback", async () => {
    setTauriWindowMock(false);
    expect(isTauriRuntime()).toBe(false);

    const previewHostStatus = await fetchHostStatus();
    expect(previewHostStatus.host_spki_sha256).toBeTruthy();
    expect(PREVIEW_CONTROLLER_SPKI_SHA256).toMatch(/^spki-[0-9a-f]{64}$/);
    expect(PREVIEW_CONTROLLER_SPKI_SHA256).not.toBe(previewHostStatus.host_spki_sha256);

    const resp1 = await assistRedeem({
      nine_digit_code: "987 654 321",
      temp_code: "ab12cd",
      controller_device_id: "browser-ctrl",
      controller_spki_sha256: "",
      controller_name: "LinkPulse Browser Preview",
    });
    expect(resp1.grant.controller_spki_sha256).toBe(PREVIEW_CONTROLLER_SPKI_SHA256);
    expect(resp1.grant.controller_spki_sha256).not.toBe(previewHostStatus.host_spki_sha256);
    expect(resp1.grant.controller_spki_sha256).not.toBe(resp1.target_spki_sha256);
    expect(getLastRedeemedAssist(resp1.grant.session_id)?.assist_id).toBe(resp1.assist_id);

    // Deterministic across repeated empty-SPKI calls.
    const resp2 = await assistRedeem({
      nine_digit_code: "987654321",
      temp_code: "AB12CD",
      controller_device_id: "browser-ctrl",
      controller_spki_sha256: "   ",
      controller_name: "LinkPulse Browser Preview",
    });
    expect(resp2.grant.controller_spki_sha256).toBe(PREVIEW_CONTROLLER_SPKI_SHA256);

    // Redeeming a locally created preview ticket enforces temp_code and still binds PREVIEW_CONTROLLER_SPKI_SHA256.
    const ticket = await assistCreateTicket(SESSION_PERMISSION_CONTROL_ONLY, 900);
    await expect(
      assistRedeem({
        nine_digit_code: ticket.nine_digit_code,
        temp_code: "WRONG1",
        controller_device_id: "browser-ctrl",
        controller_spki_sha256: "",
        controller_name: "LinkPulse Browser Preview",
      })
    ).rejects.toThrow("临时验证码不正确");

    const ticketResp = await assistRedeem({
      nine_digit_code: ticket.nine_digit_code,
      temp_code: ticket.temp_code,
      controller_device_id: "browser-ctrl",
      controller_spki_sha256: "",
      controller_name: "LinkPulse Browser Preview",
    });
    expect(ticketResp.assist_id).toBe(ticket.assist_id);
    expect(ticketResp.grant.controller_spki_sha256).toBe(PREVIEW_CONTROLLER_SPKI_SHA256);
    expect(ticketResp.grant.controller_spki_sha256).not.toBe(previewHostStatus.host_spki_sha256);
    expect(ticketResp.grant.allowed_permissions).toEqual(SESSION_PERMISSION_CONTROL_ONLY);
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("ignores stale hydrate getHostControlledState response and related host slices when a newer disconnect push arrived mid-hydrate", async () => {
    const staleHydratePull = createDeferred<{
      active_sessions: number;
      controllers: Array<{ uuid: string; name: string; view_only: boolean; os: "macos" }>;
      started_at_ms: number | null;
    }>();

    const { bridge, getHandlers } = createMockBridge({
      getHostControlledState: vi.fn(() => staleHydratePull.promise),
      fetchLocalHostState: vi.fn(async () => ({
        ...DEFAULT_LOCAL_HOST,
        active_sessions: 1,
      })),
      fetchHostStatus: vi.fn(async () => ({
        contract_version: 1,
        support_level: "full_host" as const,
        allow_remote: true,
        engine_installed: true,
        engine_running: true,
        view_only_enforced: false,
        active_sessions: 1,
        host_spki_sha256: "spki-local",
        degradation: null,
        missing_permissions: [],
        capabilities: makeHostCaps(),
        summary: "stale active during hydrate",
        updated_at: "2026-12-27T00:00:00.000Z",
      })),
      listTrustedClients: vi.fn(async () => [
        {
          uuid: "mac-1",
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
      ]),
    });
    const store = createDesktopStore({ bridge });
    await store.start();

    const hydratePromise = store.hydrate();
    // Wait a tick so hydrate has dispatched getHostControlledState
    await Promise.resolve();
    await Promise.resolve();

    // While hydrate is in flight, a newer live push arrives with disconnect (0 sessions)
    getHandlers()?.onHostControlledState?.({
      active_sessions: 0,
      controllers: [],
      started_at_ms: null,
    });

    // Now the stale hydrate response resolves with old active_sessions = 1 + connected client ->
    // MUST NOT resurrect hostControlled, localHost, hostRuntimeStatus, or trustedClients[].connected!
    staleHydratePull.resolve({
      active_sessions: 1,
      controllers: [
        { uuid: "mac-1", name: "fireworksdeMacBook-Air", view_only: false, os: "macos" },
      ],
      started_at_ms: 1_700_000_000_000,
    });
    await hydratePromise;

    const snap = store.getSnapshot();
    expect(snap.hostControlledAuthoritative).toBe(true);
    expect(snap.hostControlled.active_sessions).toBe(0);
    expect(snap.hostControlled.controllers).toEqual([]);
    expect(snap.localHost.active_sessions).toBe(0);
    expect(snap.hostRuntimeStatus?.active_sessions).toBe(0);
    expect(snap.trustedClients).toHaveLength(1);
    expect(snap.trustedClients[0]?.connected).toBe(false);
    store.dispose();
  });
});
