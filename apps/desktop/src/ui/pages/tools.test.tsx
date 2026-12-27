import { createElement, Fragment, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const { invokeMock, listenMock, showToastMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  listenMock: vi.fn(),
  showToastMock: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: invokeMock,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: listenMock,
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
    Button: ({
      children,
      loading,
      loadingText,
      variant: _variant,
      size: _size,
      ...rest
    }: Record<string, unknown> & {
      children?: ReactNode;
      loading?: boolean;
      loadingText?: string;
    }) => createElement("button", rest, loading && loadingText ? loadingText : children),
    Card: ({ children, ...rest }: Record<string, unknown> & { children?: ReactNode }) =>
      createElement("div", rest, children),
    Input: (props: Record<string, unknown>) => createElement("input", props),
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

import {
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  resetBrowserPreviewState,
  TauriBridgeError,
  type DesktopBridge,
} from "../../lib/tauriBridge";
import {
  TOOL_PERMISSION_ALL,
  TOOL_PERMISSION_NONE,
  type HostCapabilities,
  type HostRuntimeStatus,
  type PortForwardRule,
  type RemoteDirEntry,
  type SessionGrant,
  type TransferItem,
} from "../../types";
import { capabilitiesGate, createDesktopStore } from "../store";
import type { AppNavActions, MockDevice } from "../types";
import {
  DEFAULT_PORT_FORWARD_BIND,
  PortForwardingPage,
  RemoteSessionPage,
  TerminalPage,
  clampTerminalDimensions,
  closeTerminalSessionAction,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64,
  formatByteSize,
  formatLocalForwardAddress,
  normalizeTerminalEventPayload,
  openTerminalSessionAction,
  removePortForwardRuleAction,
  resizeTerminalSessionAction,
  resolveTerminalGate,
  sendRemoteSasAction,
  sendTerminalCommand,
  shouldRenderWebViewSessionPreview,
  stripAnsiSequences,
  togglePortForwardRuleAction,
  upsertPortForwardRuleAction,
  validatePortForwardDraft,
} from "./SessionToolsPages";
import FileTransferPage, {
  TRANSFER_SOURCE_META,
  buildDownloadTransferRequest,
  cancelFileTransferAction,
  computeTransferPercent,
  joinLocalPath,
  joinRemotePath,
  normalizeTransferEventPayload,
  parentDirOf,
  parentRemotePath,
  pauseFileTransferAction,
  resolveFileTransferGates,
  resumeFileTransferAction,
  startFileTransferAction,
  upsertTransferItem,
} from "./FileTransferPage";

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
    quality: "均衡",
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
      allowFiles: true,
      verification: "临时验证码",
      code: "K7M9P2",
      customCode: "",
      autoStart: true,
      awake: true,
      update: true,
      wake: true,
      dragFile: true,
      detect: false,
      receivePath: "C:\\Users\\demo\\Downloads\\LinkPulse",
      closeAction: "后台运行",
      proxy: "不使用代理",
      host: "127.0.0.1",
      port: "7890",
      server: "signal.linkpulse.local:443",
      shortcuts: [],
      localKeys: [],
      winKey: "Command",
      altKey: "Option",
      lock: "",
    },
    configure: vi.fn(),
    updateDevice: vi.fn(),
    account: "demo@linkpulse.local",
    setAccount: vi.fn(),
    incoming: null,
    setIncoming: vi.fn(),
    target: () => device,
    assist: vi.fn(),
    connected: vi.fn(),
    rules: {},
    setRules: vi.fn(),
    route: { kind: "terminal", deviceId: device.id },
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
    session_id: "sess-tools-1",
    target_device_id: "workstation",
    token: "grant-token-tools",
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

function makeMockBridge(
  isTauri: boolean,
  overrides: Partial<DesktopBridge> = {}
): DesktopBridge {
  const hostStatus: HostRuntimeStatus = {
    contract_version: 1,
    support_level: "full_host",
    allow_remote: true,
    engine_installed: true,
    engine_running: true,
    view_only_enforced: false,
    active_sessions: 0,
    host_spki_sha256: "spki-host",
    degradation: null,
    missing_permissions: [],
    capabilities: makeHostCaps(),
    summary: "ready",
    updated_at: "2026-12-27T00:00:00.000Z",
  };
  return {
    isTauriRuntime: vi.fn(() => isTauri),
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
    fetchHostStatus: vi.fn(async () => hostStatus),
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
    respondLanPair: vi.fn(),
    fetchQualityPreset: vi.fn(async () => "original" as const),
    updateQualityPreset: vi.fn(),
    getActiveSession: vi.fn(async () => null),
    startRemoteSession: vi.fn(),
    stopRemoteSession: vi.fn(async () => {}),
    sendWakeOnLan: vi.fn(),
    terminalOpen: vi.fn(async (req) => ({
      terminal_id: "term-1",
      target_device_id: req.target_device_id,
      shell: "powershell.exe",
      pid: 4321,
      cols: req.cols,
      rows: req.rows,
    })),
    terminalWrite: vi.fn(async () => {}),
    terminalResize: vi.fn(async () => {}),
    terminalClose: vi.fn(async () => {}),
    portForwardList: vi.fn(async () => []),
    portForwardUpsert: vi.fn(async (_id, rule) => ({ ...rule })),
    portForwardRemove: vi.fn(async () => {}),
    clipboardGetState: vi.fn(),
    clipboardSyncText: vi.fn(),
    clipboardOfferFiles: vi.fn(),
    clipboardRequestFiles: vi.fn(),
    fileTransferListDir: vi.fn(async () => []),
    fileTransferListQueue: vi.fn(async () => []),
    fileTransferStart: vi.fn(async (_dev, req) => ({
      transfer_id: req.transfer_id,
      direction: req.direction,
      source_kind: req.source_kind,
      file_name: req.local_path.split(/[\\/]/).pop() || "file.bin",
      local_path: req.local_path,
      remote_path: req.remote_dir,
      total_bytes: 1024,
      transferred_bytes: 0,
      sha256: null,
      state: "pending" as const,
      conflict_policy: req.conflict_policy,
      error: null,
    })),
    fileTransferPause: vi.fn(async (transferId) => ({
      transfer_id: transferId,
      direction: "upload" as const,
      source_kind: "file_manager" as const,
      file_name: "demo.zip",
      local_path: "C:\\demo.zip",
      remote_path: "/Downloads/demo.zip",
      total_bytes: 1000,
      transferred_bytes: 400,
      sha256: null,
      state: "paused" as const,
      conflict_policy: "rename" as const,
      error: null,
    })),
    fileTransferResume: vi.fn(async (transferId) => ({
      transfer_id: transferId,
      direction: "upload" as const,
      source_kind: "file_manager" as const,
      file_name: "demo.zip",
      local_path: "C:\\demo.zip",
      remote_path: "/Downloads/demo.zip",
      total_bytes: 1000,
      transferred_bytes: 400,
      sha256: null,
      state: "active" as const,
      conflict_policy: "rename" as const,
      error: null,
    })),
    fileTransferCancel: vi.fn(async () => {}),
    assistGetIdentity: vi.fn(),
    assistSetConfig: vi.fn(),
    assistCreateTicket: vi.fn(),
    assistRedeem: vi.fn(),
    assistRevokeTicket: vi.fn(),
    favoriteList: vi.fn(),
    favoriteAdd: vi.fn(),
    favoriteRemove: vi.fn(),
    deviceRemarkList: vi.fn(),
    deviceRemarkSet: vi.fn(),
    deviceRemarkRemove: vi.fn(),
    desktopPrefsGet: vi.fn(),
    desktopPrefsUpdate: vi.fn(),
    clientLockStatus: vi.fn(),
    clientLockSetPassword: vi.fn(),
    clientLockVerify: vi.fn(),
    clientLockClear: vi.fn(),
    clientLockNow: vi.fn(),
    subscribeEngineEvents: vi.fn(async () => () => {}),
    ...overrides,
  };
}

function renderWithDarwinProviders(element: ReactElement): string {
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
          createElement(ToastProvider, null, element)
        )
      )
    )
  );
}

afterEach(() => {
  invokeMock.mockReset();
  listenMock.mockReset();
  resetBrowserPreviewState();
});

describe("TerminalPage: UTF-8 Base64 codec, event normalization, and capability gating", () => {
  it("round-trips ASCII, CJK UTF-8, emojis, and control characters losslessly", () => {
    const samples = [
      "",
      "ls -la\n",
      "echo 你好，瞬连 LinkPulse 🚀\r\n",
      "\x1b[32mOK\x1b[0m\t中文路径/测试文件.txt\n",
    ];
    for (const sample of samples) {
      const encoded = encodeUtf8ToBase64(sample);
      expect(decodeBase64ToUtf8(encoded)).toBe(sample);
    }
    expect(encodeUtf8ToBase64("ls -la\n")).toBe("bHMgLWxhCg==");
    expect(() => decodeBase64ToUtf8("%%%invalid%%%")).toThrow();
  });

  it("strips ANSI escape codes cleanly while preserving printable UTF-8 and newlines", () => {
    const raw = "\x1b[1;32muser@host\x1b[0m:\x1b[34m~/项目\x1b[0m$ \r\n输出完成\r\n";
    expect(stripAnsiSequences(raw)).toBe("user@host:~/项目$ \n输出完成\n");
  });

  it("clamps terminal resize dimensions safely", () => {
    expect(clampTerminalDimensions(10, 4)).toEqual({ cols: 40, rows: 12 });
    expect(clampTerminalDimensions(500, 300)).toEqual({ cols: 320, rows: 120 });
    expect(clampTerminalDimensions(120, 36)).toEqual({ cols: 120, rows: 36 });
  });

  it("encodes commands as UTF-8 Base64 and invokes terminalOpen/Write/Resize/Close with gating", async () => {
    const bridge = makeMockBridge(true);
    const allowedGate = resolveTerminalGate(true, makeHostCaps(), makeGrant());
    const deniedGate = resolveTerminalGate(
      true,
      makeHostCaps(),
      makeGrant({ revoked: true })
    );

    const session = await openTerminalSessionAction(bridge, "workstation", 500, 10, allowedGate);
    expect(session.terminal_id).toBe("term-1");
    expect(bridge.terminalOpen).toHaveBeenCalledWith({
      target_device_id: "workstation",
      cols: 320,
      rows: 12,
    });

    await expect(
      openTerminalSessionAction(bridge, "workstation", 100, 30, deniedGate)
    ).rejects.toThrow("已被撤销");

    const b64Win = await sendTerminalCommand(bridge, "term-1", "dir 中文", "windows");
    expect(decodeBase64ToUtf8(b64Win)).toBe("dir 中文\r\n");
    expect(bridge.terminalWrite).toHaveBeenCalledWith("term-1", b64Win);

    const b64Mac = await sendTerminalCommand(bridge, "term-2", "pwd", "macos");
    expect(decodeBase64ToUtf8(b64Mac)).toBe("pwd\n");
    expect(bridge.terminalWrite).toHaveBeenCalledWith("term-2", b64Mac);

    const resized = await resizeTerminalSessionAction(bridge, "term-1", 132, 42);
    expect(resized).toEqual({ cols: 132, rows: 42 });
    expect(bridge.terminalResize).toHaveBeenCalledWith("term-1", 132, 42);

    await closeTerminalSessionAction(bridge, "term-1");
    expect(bridge.terminalClose).toHaveBeenCalledWith("term-1");
  });

  it("normalizes both unified and split Tauri terminal event streams", () => {
    expect(
      normalizeTerminalEventPayload("linkpulse://terminal-event", {
        op: "output",
        terminal_id: "t-1",
        data_b64: encodeUtf8ToBase64("hello\n"),
      })
    ).toEqual({
      kind: "output",
      terminal_id: "t-1",
      data_b64: encodeUtf8ToBase64("hello\n"),
    });

    expect(
      normalizeTerminalEventPayload("linkpulse://terminal-output", {
        terminal_id: "t-1",
        data_b64: encodeUtf8ToBase64("chunk"),
      })
    ).toEqual({
      kind: "output",
      terminal_id: "t-1",
      data_b64: encodeUtf8ToBase64("chunk"),
    });

    expect(
      normalizeTerminalEventPayload("linkpulse://terminal-exited", {
        terminal_id: "t-1",
        exit_code: 0,
        reason: "shell closed",
      })
    ).toEqual({
      kind: "exited",
      terminal_id: "t-1",
      exit_code: 0,
      reason: "shell closed",
    });

    expect(
      normalizeTerminalEventPayload("linkpulse://terminal-error", {
        terminal_id: "t-1",
        message: "权限已被撤销",
      })
    ).toEqual({
      kind: "error",
      terminal_id: "t-1",
      message: "权限已被撤销",
    });
  });

  it("supports opening Terminal independently without video permission when terminal is granted", () => {
    const caps = makeHostCaps();
    const standaloneGrant = makeGrant({
      allowed_permissions: {
        view: false,
        input: false,
        tools: { ...TOOL_PERMISSION_NONE, terminal: true },
      },
    });
    const gate = resolveTerminalGate(true, caps, standaloneGrant);
    expect(gate.allowed).toBe(true);
    expect(gate.status).toBe("ready");
    expect(gate.independentOfVideo).toBe(true);
  });

  it("gates terminal when unsupported, ungranted, revoked, or in browser preview", () => {
    const unsupported = resolveTerminalGate(
      true,
      makeHostCaps({ tools: { ...makeHostCaps().tools!, terminal: false } }),
      makeGrant()
    );
    expect(unsupported.allowed).toBe(false);
    expect(unsupported.status).toBe("gated");
    expect(unsupported.reason).toContain("未开放远端终端");

    const ungranted = resolveTerminalGate(
      true,
      makeHostCaps(),
      makeGrant({
        allowed_permissions: { view: true, input: true, tools: { ...TOOL_PERMISSION_NONE } },
      })
    );
    expect(ungranted.allowed).toBe(false);
    expect(ungranted.status).toBe("gated");
    expect(ungranted.reason).toContain("未授予远端终端权限");

    const revoked = resolveTerminalGate(true, makeHostCaps(), makeGrant({ revoked: true }));
    expect(revoked.allowed).toBe(false);
    expect(revoked.status).toBe("revoked");
    expect(revoked.reason).toContain("已被撤销");

    const preview = resolveTerminalGate(false, makeHostCaps(), makeGrant());
    expect(preview.allowed).toBe(false);
    expect(preview.status).toBe("preview_unsupported");
  });

  it("renders TerminalPage with disabled input and clear reason when gated, and never renders fake help echoes", () => {
    const bridge = makeMockBridge(true);
    const store = createDesktopStore({ bridge });
    const deniedGrant = makeGrant({
      allowed_permissions: { view: true, input: true, tools: { ...TOOL_PERMISSION_NONE } },
    });

    const html = renderWithDarwinProviders(
      createElement(TerminalPage, {
        device: makeDevice(),
        nav: makeNav(),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: deniedGrant,
      })
    );

    expect(html).toContain("当前会话未授予远端终端权限");
    expect(html).toContain("disabled");
    expect(html).not.toContain("输入 help 查看可用命令");

    const previewBridge = makeMockBridge(false);
    const previewStore = createDesktopStore({ bridge: previewBridge });
    const previewHtml = renderWithDarwinProviders(
      createElement(TerminalPage, {
        device: makeDevice(),
        nav: makeNav(),
        store: previewStore,
        bridge: previewBridge,
      })
    );
    expect(previewHtml).toContain("纯浏览器预览模式");
    expect(previewHtml).toContain("disabled");
  });
});

describe("PortForwardingPage: 127.0.0.1 loopback lock, validation, stats, and rule operations", () => {
  it("locks local_bind to 127.0.0.1 and rejects public/non-loopback bind addresses", () => {
    expect(DEFAULT_PORT_FORWARD_BIND).toBe("127.0.0.1");

    const okRes = validatePortForwardDraft(
      {
        name: "PostgreSQL",
        localPort: 15432,
        remoteHost: "127.0.0.1",
        remotePort: 5432,
      },
      []
    );
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.rule.local_bind).toBe("127.0.0.1");
      expect(formatLocalForwardAddress(okRes.rule)).toBe("127.0.0.1:15432");
    }

    for (const unsafeBind of ["0.0.0.0", "::", "*", "192.168.1.50"]) {
      const bad = validatePortForwardDraft(
        {
          name: "Unsafe",
          localBind: unsafeBind,
          localPort: 18080,
          remoteHost: "127.0.0.1",
          remotePort: 8080,
        },
        []
      );
      expect(bad.ok).toBe(false);
      if (!bad.ok) {
        expect(bad.error).toContain("127.0.0.1");
      }
    }
  });

  it("rejects duplicate local_port, invalid ports, and malformed target hosts", () => {
    const existing: PortForwardRule[] = [
      {
        id: "r-1",
        name: "Web",
        local_bind: "127.0.0.1",
        local_port: 18080,
        remote_host: "127.0.0.1",
        remote_port: 8080,
        enabled: true,
        active_connections: 2,
        bytes_tx: 4096,
        bytes_rx: 8192,
      },
    ];

    const dup = validatePortForwardDraft(
      { name: "Web2", localPort: 18080, remoteHost: "127.0.0.1", remotePort: 3000 },
      existing
    );
    expect(dup.ok).toBe(false);

    const badPort = validatePortForwardDraft(
      { name: "BadPort", localPort: 70000, remoteHost: "127.0.0.1", remotePort: 80 },
      existing
    );
    expect(badPort.ok).toBe(false);

    const badHost = validatePortForwardDraft(
      { name: "BadHost", localPort: 19000, remoteHost: "127.0.0.1 bad", remotePort: 80 },
      existing
    );
    expect(badHost.ok).toBe(false);
  });

  it("wires upsert, toggle, and remove actions to bridge and blocks when portMapping gate is denied", async () => {
    const bridge = makeMockBridge(true);
    const allowedGate = capabilitiesGate(makeHostCaps(), makeGrant()).portMapping;
    const deniedGate = capabilitiesGate(
      makeHostCaps(),
      makeGrant({
        allowed_permissions: { view: true, input: true, tools: { ...TOOL_PERMISSION_NONE } },
      })
    ).portMapping;

    const created = await upsertPortForwardRuleAction(
      bridge,
      "workstation",
      { name: "API", localPort: 19090, remoteHost: "127.0.0.1", remotePort: 9090 },
      [],
      allowedGate
    );
    expect(created.local_bind).toBe("127.0.0.1");
    expect(bridge.portForwardUpsert).toHaveBeenCalledTimes(1);

    const toggled = await togglePortForwardRuleAction(
      bridge,
      "workstation",
      created,
      false,
      allowedGate
    );
    expect(toggled.enabled).toBe(false);
    expect(toggled.local_bind).toBe("127.0.0.1");

    await removePortForwardRuleAction(bridge, "workstation", created.id, allowedGate);
    expect(bridge.portForwardRemove).toHaveBeenCalledWith("workstation", created.id);

    await expect(
      upsertPortForwardRuleAction(
        bridge,
        "workstation",
        { name: "Blocked", localPort: 19091, remoteHost: "127.0.0.1", remotePort: 9091 },
        [],
        deniedGate
      )
    ).rejects.toThrow("未授予端口映射权限");

    await expect(
      removePortForwardRuleAction(bridge, "workstation", created.id, deniedGate)
    ).rejects.toThrow("未授予端口映射权限");

    expect(bridge.portForwardUpsert).toHaveBeenCalledTimes(2);
    expect(bridge.portForwardRemove).toHaveBeenCalledTimes(1);
  });

  it("renders PortForwardingPage with locked 127.0.0.1 addresses, live connections, byte counters, and permission banner", () => {
    const bridge = makeMockBridge(true);
    const store = createDesktopStore({ bridge });
    const rules: PortForwardRule[] = [
      {
        id: "pf-1",
        name: "内部管理台",
        local_bind: "127.0.0.1",
        local_port: 18443,
        remote_host: "127.0.0.1",
        remote_port: 8443,
        enabled: true,
        active_connections: 3,
        bytes_tx: 1536,
        bytes_rx: 2 * 1024 * 1024,
      },
    ];

    expect(formatByteSize(0)).toBe("0 B");
    expect(formatByteSize(1536)).toBe("1.5 KB");
    expect(formatByteSize(2 * 1024 * 1024)).toBe("2.0 MB");

    const html = renderWithDarwinProviders(
      createElement(PortForwardingPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "port-forwarding", deviceId: "workstation" } }),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: makeGrant(),
        initialRules: rules,
      })
    );

    expect(html).toContain("127.0.0.1:18443");
    expect(html).toContain("127.0.0.1:8443");
    expect(html).toContain("3");
    expect(html).toContain("1.5 KB");
    expect(html).toContain("2.0 MB");

    const revokedHtml = renderWithDarwinProviders(
      createElement(PortForwardingPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "port-forwarding", deviceId: "workstation" } }),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: makeGrant({ revoked: true }),
        initialRules: rules,
      })
    );
    expect(revokedHtml).toContain("已被撤销");
  });
});

describe("FileTransferPage: 4 unified sources, queue state machine, SHA-256, and permission gating", () => {
  it("defines all 4 unified transfer source labels and safe directory path navigation", () => {
    expect(TRANSFER_SOURCE_META.file_manager.label).toBe("文件管理页");
    expect(TRANSFER_SOURCE_META.window_drop.label).toBe("主控 GPU 窗口拖入");
    expect(TRANSFER_SOURCE_META.host_send_float.label).toBe("被控发送浮窗");
    expect(TRANSFER_SOURCE_META.clipboard_file.label).toBe("剪贴板文件");

    expect(parentRemotePath("")).toBe("");
    expect(parentRemotePath("Downloads")).toBe("");
    expect(parentRemotePath("Downloads/Projects/2026")).toBe("Downloads/Projects");
    expect(joinRemotePath("Downloads", "report.pdf")).toBe("Downloads/report.pdf");
    expect(joinRemotePath("", "Builds")).toBe("Builds");
    expect(() => joinRemotePath("Downloads", "../etc/passwd")).toThrow();
    expect(joinLocalPath("C:\\Downloads", "report.pdf")).toBe("C:\\Downloads\\report.pdf");
    expect(joinLocalPath("C:\\Downloads", "../../evil.exe")).toBe("C:\\Downloads\\evil.exe");
    expect(() => joinLocalPath("C:\\Downloads", "..")).toThrow();
  });

  it("separates remote_dir and remote_name cleanly on download so filenames are never duplicated (I19)", async () => {
    const bridge = makeMockBridge(true);
    const gates = resolveFileTransferGates(true, makeHostCaps(), makeGrant());

    expect(parentDirOf("/Documents/report.pdf")).toBe("Documents");
    expect(parentDirOf("Documents/2026/report.pdf")).toBe("Documents/2026");
    expect(parentDirOf("/readme.md")).toBe("");
    expect(parentDirOf("readme.md")).toBe("");
    expect(parentDirOf("")).toBeNull();
    expect(() => parentDirOf("/Documents/../secret.pdf")).toThrow();

    // Primary I19 regression: downloading /Documents/report.pdf MUST pass
    // remote_dir: "Documents" and remote_name: "report.pdf" (NEVER "Documents/report.pdf").
    const req = buildDownloadTransferRequest(
      {
        name: "report.pdf",
        path: "/Documents/report.pdf",
        is_dir: false,
        size_bytes: 4096,
      },
      "",
      "C:\\Users\\demo\\Downloads\\LinkPulse",
      "rename",
      "tr-i19-download"
    );

    expect(req.direction).toBe("download");
    expect(req.remote_dir).toBe("Documents");
    expect(req.remote_dir).not.toBe("Documents/report.pdf");
    expect(req.remote_name).toBe("report.pdf");
    expect(req.local_path).toBe("C:\\Users\\demo\\Downloads\\LinkPulse\\report.pdf");

    await startFileTransferAction(bridge, "workstation", req, gates);
    expect(bridge.fileTransferStart).toHaveBeenCalledWith(
      "workstation",
      expect.objectContaining({
        transfer_id: "tr-i19-download",
        direction: "download",
        remote_dir: "Documents",
        remote_name: "report.pdf",
        local_path: "C:\\Users\\demo\\Downloads\\LinkPulse\\report.pdf",
      })
    );

    // Root-level file yields empty remote_dir and clean remote_name.
    const rootReq = buildDownloadTransferRequest(
      { name: "readme.md", path: "/readme.md", is_dir: false, size_bytes: 128 },
      "",
      "/Users/demo/Downloads/LinkPulse",
      "overwrite",
      "tr-i19-root"
    );
    expect(rootReq.remote_dir).toBe("");
    expect(rootReq.remote_name).toBe("readme.md");
    expect(rootReq.local_path).toBe("/Users/demo/Downloads/LinkPulse/readme.md");

    // Empty entry.path falls back to normalized current remotePath.
    const fallbackReq = buildDownloadTransferRequest(
      { name: "spec.txt", path: "", is_dir: false, size_bytes: 64 },
      "/Projects/Docs/",
      "/tmp/recv",
      "skip",
      "tr-i19-fallback"
    );
    expect(fallbackReq.remote_dir).toBe("Projects/Docs");
    expect(fallbackReq.remote_name).toBe("spec.txt");

    // Leading slash remote_dir or path-separator remote_name are rejected fail-closed.
    await expect(
      startFileTransferAction(
        bridge,
        "workstation",
        {
          transfer_id: "tr-bad-abs",
          direction: "download",
          source_kind: "file_manager",
          local_path: "C:\\Downloads\\report.pdf",
          remote_dir: "/Documents",
          remote_name: "report.pdf",
          conflict_policy: "rename",
        },
        gates
      )
    ).rejects.toThrow("根斜杠");
  });

  it("handles full transfer queue state transitions, progress clamping, and event normalization", () => {
    const base: TransferItem = {
      transfer_id: "tr-100",
      direction: "upload",
      source_kind: "window_drop",
      file_name: "release.tar.gz",
      local_path: "C:\\release.tar.gz",
      remote_path: "Downloads/release.tar.gz",
      total_bytes: 2000,
      transferred_bytes: 0,
      sha256: null,
      state: "pending",
      conflict_policy: "rename",
      error: null,
    };

    let queue = upsertTransferItem([], base);
    expect(computeTransferPercent(queue[0])).toBe(0);

    const activeUpdate = normalizeTransferEventPayload({
      item: { ...base, state: "active", transferred_bytes: 1000 },
    });
    expect(activeUpdate).not.toBeNull();
    queue = upsertTransferItem(queue, activeUpdate!);
    expect(queue[0].state).toBe("active");
    expect(computeTransferPercent(queue[0])).toBe(50);

    queue = upsertTransferItem(queue, { ...base, state: "paused", transferred_bytes: 1000 });
    expect(queue[0].state).toBe("paused");

    queue = upsertTransferItem(queue, {
      ...base,
      state: "completed",
      transferred_bytes: 2000,
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    });
    expect(queue[0].state).toBe("completed");
    expect(computeTransferPercent(queue[0])).toBe(100);
    expect(queue[0].sha256).toHaveLength(64);

    queue = upsertTransferItem(queue, {
      ...base,
      transfer_id: "tr-101",
      source_kind: "host_send_float",
      state: "cancelled",
      error: "对端主动取消",
    });
    expect(queue).toHaveLength(2);
    expect(queue[0].state).toBe("cancelled");
    expect(queue[0].error).toBe("对端主动取消");

    queue = upsertTransferItem(queue, {
      ...base,
      transfer_id: "tr-102",
      source_kind: "clipboard_file",
      state: "failed",
      error: "SHA-256 校验不匹配",
    });
    expect(queue[0].state).toBe("failed");
    expect(queue[0].error).toBe("SHA-256 校验不匹配");
  });

  it("enforces fine-grained upload/download permissions and browser preview isolation", async () => {
    const bridge = makeMockBridge(true);
    const caps = makeHostCaps();

    const uploadOnlyGrant = makeGrant({
      allowed_permissions: {
        view: false,
        input: false,
        tools: { ...TOOL_PERMISSION_NONE, file_upload: true, file_download: false },
      },
    });
    const uploadOnlyGates = resolveFileTransferGates(true, caps, uploadOnlyGrant);
    expect(uploadOnlyGates.upload.enabled).toBe(true);
    expect(uploadOnlyGates.download.enabled).toBe(false);

    const started = await startFileTransferAction(
      bridge,
      "workstation",
      {
        transfer_id: "tr-up-1",
        direction: "upload",
        source_kind: "file_manager",
        local_path: "C:\\docs\\spec.pdf",
        remote_dir: "Downloads",
        conflict_policy: "rename",
      },
      uploadOnlyGates
    );
    expect(started.transfer_id).toBe("tr-up-1");
    expect(bridge.fileTransferStart).toHaveBeenCalledTimes(1);

    await expect(
      startFileTransferAction(
        bridge,
        "workstation",
        {
          transfer_id: "tr-down-1",
          direction: "download",
          source_kind: "file_manager",
          local_path: "C:\\Downloads\\remote.zip",
          remote_dir: "Builds/remote.zip",
          conflict_policy: "rename",
        },
        uploadOnlyGates
      )
    ).rejects.toThrow("未授予文件下载权限");
    expect(bridge.fileTransferStart).toHaveBeenCalledTimes(1);

    const paused = await pauseFileTransferAction(
      bridge,
      { ...started, state: "active" },
      uploadOnlyGates
    );
    expect(paused.state).toBe("paused");
    expect(bridge.fileTransferPause).toHaveBeenCalledWith("tr-up-1");

    const resumed = await resumeFileTransferAction(bridge, paused, uploadOnlyGates);
    expect(resumed.state).toBe("active");
    expect(bridge.fileTransferResume).toHaveBeenCalledWith("tr-up-1");

    await cancelFileTransferAction(bridge, resumed, "用户手动中止", uploadOnlyGates);
    expect(bridge.fileTransferCancel).toHaveBeenCalledWith("tr-up-1", "用户手动中止");

    const previewGates = resolveFileTransferGates(false, caps, makeGrant());
    expect(previewGates.runtime).toBe("browser_preview");
    expect(previewGates.upload.enabled).toBe(false);
    expect(previewGates.download.enabled).toBe(false);
    await expect(
      startFileTransferAction(
        makeMockBridge(false),
        "workstation",
        {
          transfer_id: "tr-preview",
          direction: "upload",
          source_kind: "file_manager",
          local_path: "C:\\a.txt",
          remote_dir: "",
          conflict_policy: "rename",
        },
        previewGates
      )
    ).rejects.toThrow("纯浏览器预览模式");
  });

  it("renders FileTransferPage with all 4 source badges, SHA-256, failure reasons, and zero legacy mock files", () => {
    const bridge = makeMockBridge(true);
    const store = createDesktopStore({ bridge });
    const remoteEntries: RemoteDirEntry[] = [
      {
        name: "Artifacts",
        path: "Artifacts",
        is_dir: true,
        size_bytes: 0,
        modified_at: "2026-12-27T04:00:00.000Z",
      },
      {
        name: "build-v3.zip",
        path: "build-v3.zip",
        is_dir: false,
        size_bytes: 12 * 1024 * 1024,
        modified_at: "2026-12-27T05:10:00.000Z",
      },
    ];
    const queue: TransferItem[] = [
      {
        transfer_id: "t-1",
        direction: "upload",
        source_kind: "file_manager",
        file_name: "notes.md",
        local_path: "C:\\notes.md",
        remote_path: "notes.md",
        total_bytes: 1024,
        transferred_bytes: 1024,
        sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        state: "completed",
        conflict_policy: "rename",
        error: null,
      },
      {
        transfer_id: "t-2",
        direction: "upload",
        source_kind: "window_drop",
        file_name: "video.mp4",
        local_path: "C:\\video.mp4",
        remote_path: "video.mp4",
        total_bytes: 10000,
        transferred_bytes: 4500,
        sha256: null,
        state: "active",
        conflict_policy: "rename",
        error: null,
      },
      {
        transfer_id: "t-3",
        direction: "download",
        source_kind: "host_send_float",
        file_name: "logs.tar",
        local_path: "C:\\Downloads\\logs.tar",
        remote_path: "/tmp/logs.tar",
        total_bytes: 5000,
        transferred_bytes: 1200,
        sha256: null,
        state: "cancelled",
        conflict_policy: "overwrite",
        error: "被控端撤权中断",
      },
      {
        transfer_id: "t-4",
        direction: "download",
        source_kind: "clipboard_file",
        file_name: "clipboard.png",
        local_path: "C:\\Downloads\\clipboard.png",
        remote_path: "/tmp/clipboard.png",
        total_bytes: 4000,
        transferred_bytes: 500,
        sha256: null,
        state: "failed",
        conflict_policy: "skip",
        error: "磁盘空间不足",
      },
    ];

    const tauriHtml = renderWithDarwinProviders(
      createElement(FileTransferPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "file-transfer", deviceId: "workstation" } }),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: makeGrant(),
        initialRemoteEntries: remoteEntries,
        initialQueue: queue,
      })
    );

    expect(tauriHtml).toContain("文件管理页");
    expect(tauriHtml).toContain("主控 GPU 窗口拖入");
    expect(tauriHtml).toContain("被控发送浮窗");
    expect(tauriHtml).toContain("剪贴板文件");
    expect(tauriHtml).toContain("abcdef012345");
    expect(tauriHtml).toContain("被控端撤权中断");
    expect(tauriHtml).toContain("磁盘空间不足");
    expect(tauriHtml).toContain("build-v3.zip");
    expect(tauriHtml).not.toContain("设计稿.sketch");
    expect(tauriHtml).not.toContain("接口文档_v2.pdf");

    const previewBridge = makeMockBridge(false);
    const previewStore = createDesktopStore({ bridge: previewBridge });
    const previewHtml = renderWithDarwinProviders(
      createElement(FileTransferPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "file-transfer", deviceId: "workstation" } }),
        store: previewStore,
        bridge: previewBridge,
      })
    );
    expect(previewHtml).toContain("纯浏览器预览模式");
    expect(previewHtml).not.toContain("设计稿.sketch");
    expect(previewHtml).not.toContain("产品需求文档.md");
  });
});

describe("RemoteSessionPage: Tauri native GPU red-line guard and sendHostSas wiring", () => {
  it("never renders WebView DesktopScene video simulation in Tauri desktop runtime", () => {
    expect(shouldRenderWebViewSessionPreview(true)).toBe(false);
    expect(shouldRenderWebViewSessionPreview(false)).toBe(true);

    const bridge = makeMockBridge(true);
    const store = createDesktopStore({ bridge });
    const tauriHtml = renderWithDarwinProviders(
      createElement(RemoteSessionPage, {
        device: makeDevice(),
        nav: makeNav({ route: { kind: "session", deviceId: "workstation" } }),
        store,
        bridge,
        hostCapabilities: makeHostCaps(),
        sessionGrant: makeGrant(),
      })
    );

    expect(tauriHtml).toContain("native-session-summary");
    expect(tauriHtml).toContain("原生 GPU 窗口");
    expect(tauriHtml).toContain("Ctrl+Alt+Del");
    expect(tauriHtml).toContain("断开连接");
    expect(tauriHtml).toContain("远程终端");
    expect(tauriHtml).toContain("端口映射");
    expect(tauriHtml).toContain("文件传输");
    expect(tauriHtml).not.toContain("monitor-window");
    expect(tauriHtml).not.toContain("desktop-icons");
  });

  it("gates and invokes real bridge.sendHostSas without faking success", async () => {
    const bridge = makeMockBridge(true);
    const allowedGate = capabilitiesGate(makeHostCaps(), makeGrant()).sendSas;
    const deniedGate = capabilitiesGate(
      makeHostCaps({ supports_sas: false }),
      makeGrant()
    ).sendSas;

    await sendRemoteSasAction(bridge, allowedGate, false);
    expect(bridge.sendHostSas).toHaveBeenCalledTimes(1);

    await expect(sendRemoteSasAction(bridge, allowedGate, true)).rejects.toThrow("仅观看模式");
    await expect(sendRemoteSasAction(bridge, deniedGate, false)).rejects.toThrow("不支持发送");
    expect(bridge.sendHostSas).toHaveBeenCalledTimes(1);

    const failingBridge = makeMockBridge(true, {
      sendHostSas: vi.fn(async () => {
        throw new TauriBridgeError("send_host_sas", "unauthorized", "当前会话未授权发送 SAS");
      }),
    });
    await expect(sendRemoteSasAction(failingBridge, allowedGate, false)).rejects.toThrow(
      "未授权发送 SAS"
    );
  });
});
