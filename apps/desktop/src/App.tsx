import {
  Component,
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ErrorInfo,
  type ReactNode,
} from "react";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { UiKitProvider, useToast, isMacPlatform } from "./ui/kit";
import {
  buildSessionRequest,
  deviceSupportsVirtualDisplay,
  loadVirtualDisplayPreference,
  saveVirtualDisplayPreference,
} from "./lib/streamNegotiation";
import {
  assistCreateTicket,
  assistRevokeTicket,
  assistSetConfig,
  clientLockClear,
  clientLockNow,
  clientLockSetPassword,
  clientLockStatus,
  clientLockVerify,
  DEFAULT_SERVER_URL,
  desktopPrefsUpdate,
  deviceRemarkRemove,
  deviceRemarkSet,
  disconnectHostSession,
  favoriteAdd,
  favoriteRemove,
  getMacPermissionStatus,
  isTauriRuntime,
  listTrustedClients,
  listTrustedHosts,
  openPermissionSettings,
  recheckHost,
  relaunchApp,
  removeTrustedHost,
  requestMacPermissions,
  revokeClient,
  saveServerUrl,
  sendWakeOnLan,
  updateAuthPolicy,
  updateClientPermission,
  updateQualityPreset,
} from "./lib/tauriBridge";
import {
  SESSION_PERMISSION_VIEW_ONLY,
  type AssistCodeMode,
  type AssistCodeTicket,
  type AssistDeviceIdentity,
  type AssistRedeemRequest,
  type AssistRedeemResponse,
  type ClientLockStatus,
  type DesktopPreferences,
  type DeviceInfo,
  type HostRuntimeStatus,
  type LinkPulsePermission,
  type LocalHostState,
  type MacPermissionStatus,
  type PairedEngineClient,
  type PartnerFavorite,
  type PermissionKind,
  type QualityPreset,
  type RemoteAuthPolicy,
  type SessionGrant,
  type SessionPermission,
  type TrustedHostRecord,
  type WakeDeviceResponse,
} from "./types";
import { AppShell } from "./ui/AppShell";
import {
  hasMissingMacPermissions,
  MacPermissionModal,
} from "./components/MacPermissionModal";
import {
  DEFAULT_DESKTOP_SHORTCUTS,
  deriveTargetHostCapabilities,
  DesktopUiContext,
  resolveTargetSessionGrant,
  formatId,
  PRESET_TO_QUALITY_LABEL,
  QUALITY_LABEL_TO_PRESET,
  type DesktopUiContextValue,
} from "./ui/OsIcon";
import { ConnectionOverlays, StartAssistPage } from "./ui/pages/AssistConnectPages";
import { AllDevicesPage, DeviceDetailPage, FavoritesPage } from "./ui/pages/DevicePages";
import {
  capabilitiesGate,
  desktopStore,
  useDesktopStore,
  useDesktopStoreLifecycle,
  type DesktopStore,
} from "./ui/store";
import type {
  AppNavActions,
  ConnectionOverlayState,
  MockDevice,
  MockFavorite,
  MockPortRule,
  Preferences,
  ThemeMode,
  UiRoute,
} from "./ui/types";

const sessionTools = () => import("./ui/pages/SessionToolsPages");
const RemoteSessionPage = lazy(() =>
  sessionTools().then((m) => ({ default: m.RemoteSessionPage }))
);
const TerminalPage = lazy(() => sessionTools().then((m) => ({ default: m.TerminalPage })));
const PortForwardingPage = lazy(() =>
  sessionTools().then((m) => ({ default: m.PortForwardingPage }))
);
const MobilePreviewPage = lazy(() => import("./ui/pages/MobilePreviewPage"));
const FileTransferPage = lazy(() => import("./ui/pages/FileTransferPage"));
const SettingsPage = lazy(() =>
  import("./ui/pages/SettingsAuthMobilePages").then((m) => ({ default: m.SettingsPage }))
);
const LoginAccountPage = lazy(() =>
  import("./ui/pages/SettingsAuthMobilePages").then((m) => ({ default: m.LoginAccountPage }))
);

const RECENT_ASSIST_STORAGE_KEY = "linkpulse.recent_assist_ids";

function loadRecentAssistIds(): string[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(RECENT_ASSIST_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0).slice(0, 8)
      : [];
  } catch {
    return [];
  }
}

function saveRecentAssistIds(ids: string[]): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(RECENT_ASSIST_STORAGE_KEY, JSON.stringify(ids.slice(0, 8)));
  } catch {
    // Ignore storage quota or private mode failures cleanly.
  }
}

function extractHostIp(device: DeviceInfo, localIp: string, trustedAddr?: string | null): string {
  if (device.is_self && localIp) return localIp;
  const candidate = device.candidates[0]?.addr;
  if (candidate) {
    // Strip trailing :port for IPv4 or bracketed IPv6 host:port
    if (candidate.startsWith("[")) {
      const end = candidate.indexOf("]");
      if (end > 1) return candidate.slice(1, end);
    }
    const colonIdx = candidate.lastIndexOf(":");
    if (colonIdx > 0) return candidate.slice(0, colonIdx);
    return candidate;
  }
  return trustedAddr || "—";
}

function formatError(err: unknown, fallback = "操作失败，请稍后重试"): string {
  if (typeof err === "string" && err.trim()) return err;
  if (err instanceof Error && err.message.trim()) return err.message;
  return fallback;
}

/**
 * Builds the `assist_redeem` IPC request payload from user-entered assist credentials.
 *
 * Security invariant (C12): NEVER substitute the local host engine certificate
 * (`host_spki_sha256`) as `controller_spki_sha256`. Leave `controller_spki_sha256`
 * empty so the Rust backend (`assist_redeem` in `business_commands.rs`) authoritatively
 * fills the persistent controller `ClientIdentity::spki_sha256()` (and browser preview
 * fills its own dedicated deterministic preview controller SPKI).
 */
export function buildAssistRedeemRequest(
  nineDigitCode: string,
  tempCode: string,
  localHost?: Pick<LocalHostState, "device_id" | "device_name"> | null
): AssistRedeemRequest {
  const cleanNine = nineDigitCode.replace(/\D/g, "");
  const cleanTemp = tempCode.trim().toUpperCase();
  return {
    nine_digit_code: cleanNine,
    temp_code: cleanTemp,
    controller_device_id: localHost?.device_id ?? "local-controller",
    controller_spki_sha256: "",
    controller_name: localHost?.device_name ?? "LinkPulse Desktop",
  };
}

/**
 * Redeems an assist code through `DesktopStore`, keeping `controller_spki_sha256` empty
 * so the backend fills the real controller identity SPKI instead of any local host SPKI.
 */
export async function redeemAssistCodeWithStore(
  nineDigitCode: string,
  tempCode: string,
  targetStore: Pick<DesktopStore, "getSnapshot" | "redeemAssistCode"> = desktopStore
): Promise<AssistRedeemResponse> {
  const request = buildAssistRedeemRequest(
    nineDigitCode,
    tempCode,
    targetStore.getSnapshot().localHost
  );
  return targetStore.redeemAssistCode(request);
}

export type StandaloneToolWindowKind = "file-transfer" | "terminal" | "port-forwarding";

export interface StandaloneToolWindowTarget {
  kind: StandaloneToolWindowKind;
  deviceId: string;
}

function sanitizeWindowLabelPart(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "_")
    .slice(0, 48);
  return cleaned || "device";
}

export function buildToolWindowLabel(
  kind: StandaloneToolWindowKind,
  deviceId: string
): string {
  const prefix =
    kind === "file-transfer"
      ? "tool-ft"
      : kind === "terminal"
        ? "tool-term"
        : "tool-pf";
  return `${prefix}-${sanitizeWindowLabelPart(deviceId)}`;
}

function parseStandaloneToolFromLocation(): StandaloneToolWindowTarget | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  const win = params.get("window");
  if (win !== "file-transfer" && win !== "terminal" && win !== "port-forwarding") {
    return null;
  }
  return {
    kind: win,
    deviceId: (params.get("device") ?? "").trim(),
  };
}

async function openOrFocusStandaloneToolWindow(
  kind: StandaloneToolWindowKind,
  deviceId: string,
  deviceName: string
): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    const { WebviewWindow } = await import("@tauri-apps/api/webviewWindow");
    const label = buildToolWindowLabel(kind, deviceId);
    const existing = await WebviewWindow.getByLabel(label);
    if (existing) {
      await existing.unminimize().catch(() => {});
      await existing.show().catch(() => {});
      await existing.setFocus().catch(() => {});
      return true;
    }

    const meta =
      kind === "file-transfer"
        ? {
            title: `文件传输 - ${deviceName}`,
            width: 980,
            height: 660,
            minWidth: 820,
            minHeight: 540,
          }
        : kind === "terminal"
          ? {
              title: `终端远控 - ${deviceName}`,
              width: 840,
              height: 580,
              minWidth: 680,
              minHeight: 460,
            }
          : {
              title: `端口映射 - ${deviceName}`,
              width: 900,
              height: 600,
              minWidth: 760,
              minHeight: 480,
            };

    const url = `index.html?window=${kind}&device=${encodeURIComponent(deviceId)}`;
    return await new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (ok: boolean) => {
        if (settled) return;
        settled = true;
        resolve(ok);
      };
      const isMac = isMacPlatform();
      const win = new WebviewWindow(label, {
        url,
        title: meta.title,
        width: meta.width,
        height: meta.height,
        minWidth: meta.minWidth,
        minHeight: meta.minHeight,
        resizable: true,
        center: true,
        decorations: isMac,
        titleBarStyle: isMac ? "overlay" : undefined,
        hiddenTitle: isMac,
        transparent: false,
      });
      void win.once("tauri://created", () => finish(true));
      void win.once("tauri://error", () => finish(false));
      window.setTimeout(() => finish(false), 2500);
    });
  } catch {
    return false;
  }
}

function initialRouteFromUrl(standaloneTool?: StandaloneToolWindowTarget | null): UiRoute {
  if (standaloneTool) {
    return { kind: standaloneTool.kind, deviceId: standaloneTool.deviceId };
  }
  if (typeof window === "undefined") return { kind: "all-devices" };
  const params = new URLSearchParams(window.location.search);
  const page = params.get("page");
  const deviceParam = params.get("device") ?? "";
  switch (page) {
    case "all-devices":
      return { kind: "all-devices" };
    case "assist":
      return { kind: "start-assist" };
    case "favorites":
      return { kind: "favorites" };
    case "settings":
      return { kind: "settings", tab: "general" };
    case "session":
      // Architecture red line: never boot into WebView session scene in Tauri runtime.
      if (isTauriRuntime()) return { kind: "all-devices" };
      return deviceParam ? { kind: "session", deviceId: deviceParam } : { kind: "all-devices" };
    case "port-forwarding":
      return deviceParam
        ? { kind: "port-forwarding", deviceId: deviceParam }
        : { kind: "all-devices" };
    case "file-transfer":
      return deviceParam
        ? { kind: "file-transfer", deviceId: deviceParam }
        : { kind: "all-devices" };
    case "terminal":
      return deviceParam ? { kind: "terminal", deviceId: deviceParam } : { kind: "all-devices" };
    case "mobile":
      return { kind: "mobile-preview" };
    case "login":
      return { kind: "login" };
    default:
      return deviceParam ? { kind: "device", deviceId: deviceParam } : { kind: "all-devices" };
  }
}

function initialThemeFromUrl(): ThemeMode {
  if (typeof window === "undefined") return "light";
  const t = new URLSearchParams(window.location.search).get("theme");
  return t === "dark" ? "dark" : "light";
}

function AppContent({ standaloneTool }: { standaloneTool?: StandaloneToolWindowTarget | null }) {
  useDesktopStoreLifecycle();
  const store = useDesktopStore();
  const { showToast } = useToast();

  const effectiveStandaloneTool = useMemo(
    () => standaloneTool ?? parseStandaloneToolFromLocation(),
    [standaloneTool]
  );

  const [route, setRoute] = useState<UiRoute>(() => initialRouteFromUrl(effectiveStandaloneTool));
  const [theme, setThemeState] = useState<ThemeMode>(initialThemeFromUrl);
  const [preferVirtualDisplay, setPreferVirtualDisplayState] = useState<boolean>(
    loadVirtualDisplayPreference
  );

  // Reactive mirrors of store slices updated immediately by real RPC responses & push events
  const [hostStatusState, setHostStatusState] = useState<HostRuntimeStatus | null>(
    store.hostRuntimeStatus
  );
  const hostControlledPeers = store.hostControlled.controllers;
  const hostControlledSinceMs =
    store.hostControlled.active_sessions > 0
      ? store.hostControlled.started_at_ms ?? null
      : null;
  const [outboundSessionSinceMs, setOutboundSessionSinceMs] = useState<number | null>(null);
  const [authPolicyState, setAuthPolicyState] = useState<RemoteAuthPolicy>(store.authPolicy);
  const [qualityPresetState, setQualityPresetState] = useState<QualityPreset>(store.qualityPreset);
  const [trustedClientsState, setTrustedClientsState] = useState<PairedEngineClient[]>(
    store.trustedClients
  );
  const [trustedHostsState, setTrustedHostsState] = useState<TrustedHostRecord[]>(
    store.trustedHosts
  );
  const [favoritesState, setFavoritesState] = useState<PartnerFavorite[]>(store.favorites);
  const [remarksState, setRemarksState] = useState<Record<string, string>>(store.deviceRemarks);
  const [assistIdentityState, setAssistIdentityState] = useState<AssistDeviceIdentity | null>(
    store.assistIdentity
  );
  const [assistTicketState, setAssistTicketState] = useState<AssistCodeTicket | null>(
    store.assistTicket
  );
  const [desktopPrefsState, setDesktopPrefsState] = useState<DesktopPreferences | null>(
    store.desktopPrefs
  );
  const [clientLockState, setClientLockState] = useState<ClientLockStatus | null>(store.clientLock);
  const [macPermissionState, setMacPermissionState] = useState<MacPermissionStatus | null>(null);
  const [macPermissionModal, setMacPermissionModal] = useState<{
    open: boolean;
    autoRequest: boolean;
    enableAllowRemoteOnConfirm: boolean;
  }>({ open: false, autoRequest: true, enableAllowRemoteOnConfirm: false });

  const [recentAssistIds, setRecentAssistIds] = useState<string[]>(loadRecentAssistIds);
  const [overlay, setOverlay] = useState<ConnectionOverlayState>(null);
  const [lanPairModal, setLanPairModal] = useState<{
    open: boolean;
    tab: "share" | "redeem";
    targetAddr?: string;
  }>({ open: false, tab: "share" });
  const [lanPairIncomingHidden, setLanPairIncomingHidden] = useState(false);
  const [rulesOverride, setRulesOverride] = useState<Record<string, MockPortRule[]>>({});

  const lastConnectRef = useRef<{
    deviceId: string;
    viewOnly: boolean;
    grant: SessionGrant | null;
  } | null>(null);
  const lastIncomingPairIdRef = useRef<string | null>(null);
  const prevControlledCountRef = useRef<number>(store.hostControlled.active_sessions);
  const macPermRefreshInFlightRef = useRef<Promise<MacPermissionStatus | null> | null>(null);
  const macPermissionModalOpenRef = useRef<boolean>(false);

  useEffect(() => {
    macPermissionModalOpenRef.current = macPermissionModal.open;
  }, [macPermissionModal.open]);

  // Sync store push updates & hydration snapshots into local mirrors
  useEffect(() => {
    setHostStatusState(store.hostRuntimeStatus);
  }, [store.hostRuntimeStatus]);

  // Open or focus standalone tool windows (File Transfer / Terminal / Port Forwarding) requested
  // from the native GPU streaming window's Control Center `工具` submenu.
  useEffect(() => {
    if (!isTauriRuntime() || effectiveStandaloneTool) return;
    let active = true;
    let unlisten: UnlistenFn | null = null;
    void listen<{
      kind: StandaloneToolWindowKind;
      device_id: string;
      device_name?: string;
    }>("linkpulse://open-tool-window", (event) => {
      if (!active) return;
      const payload = event.payload;
      if (
        payload &&
        payload.device_id &&
        (payload.kind === "file-transfer" ||
          payload.kind === "terminal" ||
          payload.kind === "port-forwarding")
      ) {
        void openOrFocusStandaloneToolWindow(
          payload.kind,
          payload.device_id,
          payload.device_name || payload.device_id
        );
      }
    })
      .then((fn) => {
        if (!active) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [effectiveStandaloneTool]);

  // Refresh trustedClients once whenever authoritative `store.hostControlled.active_sessions` changes.
  useEffect(() => {
    const activeCount = store.hostControlled.active_sessions;
    const prevCount = prevControlledCountRef.current;
    prevControlledCountRef.current = activeCount;
    if (activeCount !== prevCount && isTauriRuntime()) {
      let active = true;
      void listTrustedClients()
        .then((clients) => {
          if (active) setTrustedClientsState(clients);
        })
        .catch(() => {});
      return () => {
        active = false;
      };
    }
    return undefined;
  }, [store.hostControlled.active_sessions]);

  // Track outbound remote session start timestamp for live ticking 连接时长 HH:MM:SS
  useEffect(() => {
    if (store.activeSession) {
      const parsed = store.connection?.startedAt ? Date.parse(store.connection.startedAt) : NaN;
      setOutboundSessionSinceMs((prev) =>
        prev ?? (Number.isFinite(parsed) ? parsed : Date.now())
      );
    } else {
      setOutboundSessionSinceMs(null);
    }
  }, [store.activeSession, store.connection?.startedAt]);
  useEffect(() => {
    setAuthPolicyState(store.authPolicy);
  }, [store.authPolicy]);
  useEffect(() => {
    setQualityPresetState(store.qualityPreset);
  }, [store.qualityPreset]);
  useEffect(() => {
    setTrustedClientsState(store.trustedClients);
  }, [store.trustedClients]);
  useEffect(() => {
    setTrustedHostsState(store.trustedHosts);
  }, [store.trustedHosts]);
  useEffect(() => {
    setFavoritesState(store.favorites);
  }, [store.favorites]);
  useEffect(() => {
    setRemarksState(store.deviceRemarks);
  }, [store.deviceRemarks]);
  useEffect(() => {
    setAssistIdentityState(store.assistIdentity);
  }, [store.assistIdentity]);
  useEffect(() => {
    if (store.assistTicket) setAssistTicketState(store.assistTicket);
  }, [store.assistTicket]);
  useEffect(() => {
    setDesktopPrefsState(store.desktopPrefs);
  }, [store.desktopPrefs]);
  useEffect(() => {
    setClientLockState(store.clientLock);
  }, [store.clientLock]);

  // Automatically reveal incoming LAN pair approval dialog when a new request arrives
  useEffect(() => {
    const reqId = store.incomingLanPair?.request_id ?? null;
    if (reqId && reqId !== lastIncomingPairIdRef.current) {
      setLanPairIncomingHidden(false);
    }
    lastIncomingPairIdRef.current = reqId;
  }, [store.incomingLanPair]);

  const refreshMacPermissionStatus = useCallback(async (): Promise<MacPermissionStatus | null> => {
    if (macPermRefreshInFlightRef.current) {
      return macPermRefreshInFlightRef.current;
    }
    const pending = getMacPermissionStatus()
      .then((snap) => {
        setMacPermissionState(snap);
        return snap;
      })
      .catch(() => null)
      .finally(() => {
        if (macPermRefreshInFlightRef.current === pending) {
          macPermRefreshInFlightRef.current = null;
        }
      });
    macPermRefreshInFlightRef.current = pending;
    return pending;
  }, []);

  // Silently probe live macOS TCC permission status once on startup (main window only) and
  // attach a `focus` listener strictly on macOS (`snap.is_macos === true`), skipping duplicate
  // refreshes while `MacPermissionModal` is already actively polling.
  useEffect(() => {
    if (!isTauriRuntime() || effectiveStandaloneTool) return;
    let active = true;
    let focusAttached = false;
    const handleFocus = () => {
      if (!active || macPermissionModalOpenRef.current) return;
      void refreshMacPermissionStatus();
    };
    void refreshMacPermissionStatus().then((snap) => {
      if (!active || !snap?.is_macos) return;
      window.addEventListener("focus", handleFocus);
      focusAttached = true;
    });
    return () => {
      active = false;
      if (focusAttached) {
        window.removeEventListener("focus", handleFocus);
      }
    };
  }, [effectiveStandaloneTool, refreshMacPermissionStatus]);

  // Sync light/dark theme to documentElement
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
      root.setAttribute("data-theme", "dark");
    } else {
      root.classList.remove("dark");
      root.setAttribute("data-theme", "light");
    }
  }, [theme]);

  const setPreferVirtualDisplay = useCallback((enabled: boolean) => {
    setPreferVirtualDisplayState(enabled);
    saveVirtualDisplayPreference(enabled);
  }, []);

  const updateDesktopPrefs = useCallback(
    async (patch: Partial<DesktopPreferences>) => {
      try {
        const updated = await desktopPrefsUpdate(patch);
        setDesktopPrefsState(updated);
      } catch (err) {
        showToast(formatError(err, "保存桌面偏好设置失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const setTheme = useCallback(
    (next: ThemeMode) => {
      setThemeState(next);
      void desktopPrefsUpdate({ theme: next })
        .then((updated) => setDesktopPrefsState(updated))
        .catch(() => {
          // Theme still applies locally if desktop_prefs_update is not yet registered.
        });
    },
    []
  );

  const refreshDevicesList = useCallback(async () => {
    try {
      await desktopStore.refreshDevices();
    } catch (err) {
      showToast(formatError(err, "刷新设备列表失败"), { type: "error" });
      throw err;
    }
  }, [showToast]);

  const refreshTrustedLists = useCallback(async () => {
    try {
      const [clients, hosts] = await Promise.all([
        listTrustedClients().catch(() => null),
        listTrustedHosts(),
      ]);
      if (clients !== null) setTrustedClientsState(clients);
      setTrustedHostsState(hosts);
    } catch (err) {
      showToast(formatError(err, "刷新已信任设备列表失败"), { type: "error" });
    }
  }, [showToast]);

  const recheckHostStatus = useCallback(async (): Promise<HostRuntimeStatus | null> => {
    try {
      const status = await recheckHost();
      setHostStatusState(status);
      showToast("本机运行态与权限检测已刷新", { type: "success" });
      return status;
    } catch (err) {
      showToast(formatError(err, "重新检测本机运行态失败"), { type: "error" });
      return null;
    }
  }, [showToast]);

  const requestMacPermissionAction = useCallback(
    async (
      kinds: PermissionKind[] = [],
      openSettings = false
    ): Promise<MacPermissionStatus | null> => {
      try {
        const snap = await requestMacPermissions(kinds, openSettings);
        setMacPermissionState(snap);
        return snap;
      } catch (err) {
        showToast(formatError(err, "申请 macOS 系统权限失败"), { type: "error" });
        return null;
      }
    },
    [showToast]
  );

  const openMacPermissionModal = useCallback(
    (opts?: { autoRequest?: boolean; enableAllowRemoteOnConfirm?: boolean }) => {
      setMacPermissionModal({
        open: true,
        autoRequest: opts?.autoRequest ?? true,
        enableAllowRemoteOnConfirm: opts?.enableAllowRemoteOnConfirm ?? false,
      });
    },
    []
  );

  const closeMacPermissionModal = useCallback(() => {
    setMacPermissionModal((prev) => ({ ...prev, open: false }));
  }, []);

  const relaunchDesktopApp = useCallback(async () => {
    try {
      await relaunchApp();
    } catch (err) {
      showToast(formatError(err, "重启应用失败，请手动退出并重新打开瞬连"), { type: "error" });
    }
  }, [showToast]);

  const applyAllowRemoteNow = useCallback(
    async (allow: boolean) => {
      try {
        await desktopStore.setAllowRemote(allow);
        const latestStatus = await recheckHost().catch(() => null);
        if (latestStatus) setHostStatusState(latestStatus);
        showToast(allow ? "已开启本机允许被远程" : "已关闭本机被控服务", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "切换本机允许被远程失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const toggleAllowRemote = useCallback(
    async (allow: boolean) => {
      if (allow && isTauriRuntime()) {
        const latestPerm = await refreshMacPermissionStatus();
        if (hasMissingMacPermissions(latestPerm)) {
          openMacPermissionModal({ autoRequest: true, enableAllowRemoteOnConfirm: true });
          return;
        }
      }
      await applyAllowRemoteNow(allow);
    },
    [applyAllowRemoteNow, openMacPermissionModal, refreshMacPermissionStatus]
  );

  const selectQualityPreset = useCallback(
    async (quality: QualityPreset) => {
      try {
        const applied = await updateQualityPreset(quality);
        setQualityPresetState(applied);
      } catch (err) {
        showToast(formatError(err, "更新画质预设失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const selectAuthPolicy = useCallback(
    async (policy: RemoteAuthPolicy) => {
      try {
        const applied = await updateAuthPolicy(policy);
        setAuthPolicyState(applied);
        showToast("远程鉴权策略已更新", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "更新远程鉴权策略失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const updateServerUrl = useCallback(
    async (url: string) => {
      try {
        await saveServerUrl(url);
        await desktopStore.hydrate();
        showToast("控制服务器地址已保存", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "保存控制服务器地址失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const syncAuthAndHydrate = useCallback(async () => {
    await desktopStore.hydrate();
  }, []);

  const wakeDevice = useCallback(
    async (deviceId: string): Promise<WakeDeviceResponse> => {
      try {
        const resp = await sendWakeOnLan(deviceId);
        showToast(resp.message || "已发送局域网唤醒包", { type: "info" });
        return resp;
      } catch (err) {
        const msg = formatError(err, "发送局域网唤醒请求失败");
        showToast(msg, { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const saveDeviceRemark = useCallback(
    async (deviceId: string, remark: string) => {
      const trimmed = remark.trim();
      if (!trimmed) return;
      try {
        const record = await deviceRemarkSet(deviceId, { remark: trimmed });
        setRemarksState((prev) => ({ ...prev, [deviceId]: record.remark }));
        showToast("设备备注已保存", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "保存设备备注失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const clearDeviceRemark = useCallback(
    async (deviceId: string) => {
      try {
        await deviceRemarkRemove(deviceId);
        setRemarksState((prev) => {
          const next = { ...prev };
          delete next[deviceId];
          return next;
        });
        showToast("设备备注已清除", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "清除设备备注失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const addPartnerFavorite = useCallback(
    async (fav: Omit<PartnerFavorite, "added_at"> & { added_at?: string }) => {
      try {
        const saved = await favoriteAdd(fav);
        setFavoritesState((prev) => [
          saved,
          ...prev.filter((item) => item.device_id !== saved.device_id),
        ]);
        showToast("已添加到收藏伙伴", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "添加收藏伙伴失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const removePartnerFavorite = useCallback(
    async (deviceId: string) => {
      try {
        await favoriteRemove(deviceId);
        setFavoritesState((prev) => prev.filter((item) => item.device_id !== deviceId));
        showToast("已取消收藏该伙伴", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "取消收藏伙伴失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const updateTrustedClientPerm = useCallback(
    async (uuid: string, permission: LinkPulsePermission, alwaysUseVirtualDisplay: boolean) => {
      try {
        await updateClientPermission(uuid, permission, alwaysUseVirtualDisplay);
        const clients = await listTrustedClients();
        setTrustedClientsState(clients);
        showToast("已更新设备访问权限", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "更新已信任设备权限失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const revokeTrustedClient = useCallback(
    async (uuid: string) => {
      try {
        await revokeClient(uuid);
        const [clients, status] = await Promise.all([
          listTrustedClients().catch(() => null),
          recheckHost().catch(() => null),
        ]);
        if (clients !== null) {
          setTrustedClientsState(clients);
        } else {
          setTrustedClientsState((prev) => prev.filter((c) => c.uuid !== uuid));
        }
        if (status) setHostStatusState(status);
        showToast("已解除该客户端信任", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "解除客户端信任失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const removeTrustedHostRecord = useCallback(
    async (deviceId: string) => {
      try {
        await removeTrustedHost(deviceId);
        const hosts = await listTrustedHosts();
        setTrustedHostsState(hosts);
        await desktopStore.refreshDevices().catch(() => {});
        showToast("已移除该远端主机信任", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "移除远端主机信任失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const disconnectActiveHostSession = useCallback(
    async (uuid: string | null = null) => {
      try {
        await disconnectHostSession(uuid);
        const [clients, status] = await Promise.all([
          listTrustedClients().catch(() => null),
          recheckHost().catch(() => null),
        ]);
        if (clients !== null) setTrustedClientsState(clients);
        if (status) setHostStatusState(status);
        showToast("已断开本机活跃远程会话", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "断开远程会话失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const openHostPermissionSettings = useCallback(
    async (kind: PermissionKind) => {
      try {
        await openPermissionSettings(kind);
      } catch (err) {
        showToast(formatError(err, "无法打开系统权限设置"), { type: "error" });
      }
    },
    [showToast]
  );

  const updateAssistConfig = useCallback(
    async (allowAssist: boolean, codeMode: AssistCodeMode) => {
      try {
        const updated = await assistSetConfig(allowAssist, codeMode);
        setAssistIdentityState(updated);
        void desktopPrefsUpdate({ allow_assist: allowAssist, assist_code_mode: codeMode })
          .then((prefs) => setDesktopPrefsState(prefs))
          .catch(() => {});
        showToast("远程协助配置已更新", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "更新远程协助配置失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const createAssistCodeTicket = useCallback(
    async (
      allowedPermissions: SessionPermission = SESSION_PERMISSION_VIEW_ONLY,
      maxDurationSecs = 1800
    ): Promise<AssistCodeTicket> => {
      try {
        const ticket = await assistCreateTicket(allowedPermissions, maxDurationSecs);
        setAssistTicketState(ticket);
        showToast("已生成新的远程协助临时验证码", { type: "success" });
        return ticket;
      } catch (err) {
        showToast(formatError(err, "生成远程协助验证码失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const revokeAssistCodeTicket = useCallback(
    async (assistId: string) => {
      try {
        await assistRevokeTicket(assistId);
        setAssistTicketState((prev) => (prev?.assist_id === assistId ? null : prev));
        showToast("已撤销当前远程协助票据", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "撤销远程协助票据失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const connectToDevice = useCallback(
    async (
      deviceId: string,
      opts?: { viewOnly?: boolean; grant?: SessionGrant | null }
    ) => {
      const viewOnly = Boolean(opts?.viewOnly);
      const grant = opts?.grant ?? (store.activeGrant?.target_device_id === deviceId ? store.activeGrant : null);
      const existing = store.devices.find((d) => d.device_id === deviceId);

      // Build target DeviceInfo (supports assist-redeemed partners not yet in LAN list)
      const targetDevice: DeviceInfo | undefined =
        existing ??
        (grant
          ? {
              device_id: deviceId,
              name:
                remarksState[deviceId]?.trim() ||
                favoritesState.find((f) => f.device_id === deviceId)?.name ||
                deviceId,
              os: favoritesState.find((f) => f.device_id === deviceId)?.os ?? "windows",
              os_version: "远程协助主机",
              status: "online",
              latency_ms: null,
              connection_label: "远程协助会话",
              display_label: "自适应分辨率",
              codec_label: "HEVC / H264",
              capabilities: {
                os: favoritesState.find((f) => f.device_id === deviceId)?.os ?? "windows",
                max_resolution: "1920x1080",
                max_fps: 60,
                codecs: ["hevc", "h264"],
                chroma_444: false,
                virtual_display: false,
              },
              candidates: grant.candidates ?? [],
              allow_remote: true,
            }
          : undefined);

      if (!targetDevice) {
        showToast("未找到目标设备信息，请先刷新设备列表或完成配对", { type: "error" });
        return;
      }

      if (targetDevice.is_self) {
        showToast("不能远程连接本机自身", { type: "warning" });
        return;
      }

      if (targetDevice.status === "offline" && !grant) {
        showToast("目标设备当前离线，请先使用局域网唤醒开机或等待上线", { type: "warning" });
        return;
      }

      const targetCaps = deriveTargetHostCapabilities(targetDevice, store, hostStatusState, grant);
      const gates = capabilitiesGate(targetCaps, grant);
      const entryGate = viewOnly ? gates.viewOnly : gates.remoteDesktop;
      if (!entryGate.enabled) {
        showToast(entryGate.reason || "当前不具备连接该设备的权限", { type: "warning" });
        return;
      }

      const request = buildSessionRequest(targetDevice, {
        quality: qualityPresetState,
        viewOnly,
        virtualDisplay: preferVirtualDisplay,
        hostCapabilities: targetCaps,
        requestedPermissions: grant?.allowed_permissions ?? null,
      });

      lastConnectRef.current = { deviceId: targetDevice.device_id, viewOnly, grant };

      try {
        await desktopStore.startConnection(request, { grant });
        // Architecture red line: NEVER navigate into WebView DesktopScene in Tauri runtime.
        // Native Metal / D3D11 GPU window is spawned directly by Rust `start_remote_session`,
        // and ConnectionOverlays closes automatically upon real `first_frame_presented`.
      } catch {
        // Error state & diagnostic notice are recorded inside desktopStore.connection.
      }
    },
    [
      favoritesState,
      hostStatusState,
      preferVirtualDisplay,
      qualityPresetState,
      remarksState,
      showToast,
      store,
    ]
  );

  const retryLastConnection = useCallback(async () => {
    const last = lastConnectRef.current;
    if (!last) return;
    await connectToDevice(last.deviceId, { viewOnly: last.viewOnly, grant: last.grant });
  }, [connectToDevice]);

  const redeemAssistCode = useCallback(
    async (nineDigitCode: string, tempCode: string): Promise<AssistRedeemResponse> => {
      const cleanNine = nineDigitCode.replace(/\D/g, "");
      const resp = await redeemAssistCodeWithStore(nineDigitCode, tempCode, desktopStore);

      const formattedCode = formatId(cleanNine);
      setRecentAssistIds((prev) => {
        const next = [formattedCode, ...prev.filter((id) => id !== formattedCode)].slice(0, 8);
        saveRecentAssistIds(next);
        return next;
      });
      setOverlay(null);

      const grantViewOnly = !resp.grant.allowed_permissions.input;
      await connectToDevice(resp.target_device_id, {
        viewOnly: grantViewOnly,
        grant: resp.grant,
      });

      return resp;
    },
    [connectToDevice]
  );

  const setClientLockPasswordAction = useCallback(
    async (password: string) => {
      try {
        const status = await clientLockSetPassword(password);
        setClientLockState(status);
        showToast("客户端锁定密码已启用", { type: "success" });
      } catch (err) {
        showToast(formatError(err, "设置客户端锁定密码失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const verifyClientLockPasswordAction = useCallback(async (password: string): Promise<boolean> => {
    const ok = await clientLockVerify(password);
    if (ok) {
      const latest = await clientLockStatus().catch(() => ({
        enabled: true,
        locked: false,
        algorithm: clientLockState?.algorithm ?? ("none" as const),
      }));
      setClientLockState(latest);
    }
    return ok;
  }, [clientLockState?.algorithm]);

  const clearClientLockPasswordAction = useCallback(
    async (currentPassword: string) => {
      try {
        const status = await clientLockClear(currentPassword);
        setClientLockState(status);
        showToast("已关闭客户端锁定", { type: "info" });
      } catch (err) {
        showToast(formatError(err, "关闭客户端锁定失败"), { type: "error" });
        throw err;
      }
    },
    [showToast]
  );

  const lockClientNowAction = useCallback(async () => {
    try {
      const status = await clientLockNow();
      setClientLockState(status);
    } catch (err) {
      showToast(formatError(err, "锁定客户端失败"), { type: "error" });
      throw err;
    }
  }, [showToast]);

  const sendCtrlAltDel = useCallback(async () => {
    try {
      await desktopStore.sendHostSas();
      showToast("已发送 Ctrl + Alt + Delete", { type: "info" });
    } catch (err) {
      showToast(formatError(err, "发送 Ctrl + Alt + Delete 失败"), { type: "error" });
      throw err;
    }
  }, [showToast]);

  // Map real DeviceInfo[] from desktopStore into MockDevice[] shape for shared UI & tools
  const uiDevices = useMemo<MockDevice[]>(() => {
    const qualityLabel = PRESET_TO_QUALITY_LABEL[qualityPresetState];
    return store.devices.map((d) => {
      const trustedHost = trustedHostsState.find((h) => h.device_id === d.device_id);
      const fav = favoritesState.find((f) => f.device_id === d.device_id);
      const remark = remarksState[d.device_id]?.trim();
      const displayCode =
        d.is_self && assistIdentityState?.nine_digit_code
          ? formatId(assistIdentityState.nine_digit_code)
          : fav?.nine_digit_code
            ? formatId(fav.nine_digit_code)
            : d.device_id;

      return {
        id: d.device_id,
        name: remark || d.name,
        os: d.os,
        category: d.os === "ios" || d.os === "android" ? "mobile" : "computer",
        online: d.status === "online" || d.status === "in_session",
        isLocal: Boolean(d.is_self),
        ip: extractHostIp(d, store.localHost.local_ip, trustedHost?.last_known_addr),
        deviceCode: displayCode,
        resolution: d.display_label || d.capabilities.max_resolution || "—",
        systemVersion: d.os_version || d.os,
        lastSeen:
          d.status === "online"
            ? d.connection_label || "在线"
            : d.status === "in_session"
              ? "远控中"
              : d.last_seen || "离线",
        quality: qualityLabel,
        virtual: preferVirtualDisplay && deviceSupportsVirtualDisplay(d),
      };
    });
  }, [
    assistIdentityState,
    favoritesState,
    preferVirtualDisplay,
    qualityPresetState,
    remarksState,
    store.devices,
    store.localHost.local_ip,
    trustedHostsState,
  ]);

  // Map real PartnerFavorite[] into MockFavorite[] for AppNavActions compatibility
  const uiFavorites = useMemo<MockFavorite[]>(() => {
    return favoritesState.map((f) => {
      const live = store.devices.find((d) => d.device_id === f.device_id);
      return {
        id: f.device_id,
        deviceCode: f.nine_digit_code ? formatId(f.nine_digit_code) : f.device_id,
        note: f.remark?.trim() || f.name,
        os: f.os,
        online: live ? live.status === "online" || live.status === "in_session" : false,
      };
    });
  }, [favoritesState, store.devices]);

  // Map real backend preferences into Preferences shape for AppNavActions compatibility
  const prefs = useMemo<Preferences>(() => {
    const dp = desktopPrefsState;
    const allowRemote = hostStatusState?.allow_remote ?? store.localHost.allow_remote;
    const codeMode = assistIdentityState?.code_mode ?? dp?.assist_code_mode ?? "temporary";
    const proxyLabel =
      dp?.proxy_protocol === "http"
        ? "HTTP"
        : dp?.proxy_protocol === "socks5"
          ? "SOCKS5"
          : "不使用代理";
    return {
      allowRemote,
      allowAssist: assistIdentityState?.allow_assist ?? dp?.allow_assist ?? true,
      allowAccount: dp?.allow_same_account ?? true,
      allowFiles: dp?.allow_assist_file_transfer ?? false,
      verification: codeMode === "manual_only" ? "手动确认" : "临时验证码",
      code: assistTicketState?.temp_code ?? "",
      customCode: "",
      autoStart: dp?.auto_start ?? false,
      awake: dp?.prevent_sleep_when_hosted ?? true,
      update: dp?.auto_update ?? true,
      wake: dp?.allow_wol ?? true,
      dragFile: dp?.drag_file_send_float ?? true,
      detect: dp?.detect_clipboard_device_id ?? false,
      receivePath: dp?.receive_dir ?? "~/Downloads/LinkPulse",
      closeAction: dp?.close_action === "exit" ? "退出应用" : "后台运行",
      proxy: proxyLabel,
      host: dp?.proxy_host ?? "127.0.0.1",
      port: dp?.proxy_port ? String(dp.proxy_port) : "",
      server: store.auth.server_url || DEFAULT_SERVER_URL,
      shortcuts: dp?.shortcuts?.length ? dp.shortcuts : DEFAULT_DESKTOP_SHORTCUTS,
      localKeys: dp?.local_only_keys ?? [],
      winKey: dp?.win_key_map ?? "Command",
      altKey: dp?.alt_key_map ?? "Option",
      lock: clientLockState?.enabled ? "__enabled__" : "",
    };
  }, [
    assistIdentityState,
    assistTicketState,
    clientLockState,
    desktopPrefsState,
    hostStatusState,
    store.auth.server_url,
    store.localHost.allow_remote,
  ]);

  // Map store port forward rules (empty by default, zero mock rules)
  const portRulesMap = useMemo<Record<string, MockPortRule[]>>(() => {
    const out: Record<string, MockPortRule[]> = { ...rulesOverride };
    for (const [devId, rules] of Object.entries(store.portForwardRules)) {
      if (!(devId in out)) {
        out[devId] = rules.map((r) => ({
          id: r.id,
          name: r.name,
          localPort: r.local_port,
          targetHost: r.remote_host,
          targetPort: r.remote_port,
          enabled: r.enabled,
          status: r.enabled ? "active" : "stopped",
        }));
      }
    }
    return out;
  }, [rulesOverride, store.portForwardRules]);

  const accountLabel = store.auth.user?.display_name || store.auth.user?.account || "";

  const openLanPairModal = useCallback((tab: "share" | "redeem" = "share", targetAddr?: string) => {
    setLanPairModal({ open: true, tab, targetAddr });
  }, []);

  const closeLanPairModal = useCallback(() => {
    setLanPairModal((prev) => ({ ...prev, open: false }));
  }, []);

  const nav = useMemo<AppNavActions>(() => {
    const target = (code: string): MockDevice => {
      const digits = code.replace(/\D/g, "");
      const known = uiDevices.find(
        (d) =>
          d.id === code ||
          d.deviceCode === code ||
          (digits.length === 9 && d.deviceCode.replace(/\D/g, "") === digits)
      );
      if (known) return known;
      const fav = uiFavorites.find(
        (f) =>
          f.id === code ||
          f.deviceCode === code ||
          (digits.length === 9 && f.deviceCode.replace(/\D/g, "") === digits)
      );
      return {
        id: fav?.id ?? (digits || code),
        deviceCode: digits.length === 9 ? formatId(digits) : code,
        os: fav?.os ?? "windows",
        category: "computer",
        name: fav?.note || `伙伴设备 ${digits.length === 9 ? formatId(digits) : code}`,
        online: fav?.online ?? true,
        ip: "—",
        resolution: "自适应分辨率",
        lastSeen: "",
        systemVersion: fav?.os === "macos" ? "macOS" : "Windows",
      };
    };

    return {
      target,
      prefs,
      account: accountLabel,
      setAccount: () => {
        void desktopStore.hydrate();
      },
      incoming: store.incomingLanPair ? "pending" : null,
      setIncoming: (mode) => {
        if (mode === null && store.incomingLanPair) {
          void desktopStore.respondToIncomingLanPair(store.incomingLanPair.request_id, {
            action: "reject",
          });
        }
      },
      rules: portRulesMap,
      setRules: (id, list) => setRulesOverride((prev) => ({ ...prev, [id]: list })),
      configure: (patch) => {
        if (patch.allowRemote !== undefined) {
          void toggleAllowRemote(patch.allowRemote);
        }
        const dpPatch: Partial<DesktopPreferences> = {};
        if (patch.allowAccount !== undefined) dpPatch.allow_same_account = patch.allowAccount;
        if (patch.allowAssist !== undefined) dpPatch.allow_assist = patch.allowAssist;
        if (patch.allowFiles !== undefined) dpPatch.allow_assist_file_transfer = patch.allowFiles;
        if (patch.autoStart !== undefined) dpPatch.auto_start = patch.autoStart;
        if (patch.awake !== undefined) dpPatch.prevent_sleep_when_hosted = patch.awake;
        if (patch.update !== undefined) dpPatch.auto_update = patch.update;
        if (patch.wake !== undefined) dpPatch.allow_wol = patch.wake;
        if (patch.dragFile !== undefined) dpPatch.drag_file_send_float = patch.dragFile;
        if (patch.detect !== undefined) dpPatch.detect_clipboard_device_id = patch.detect;
        if (patch.receivePath !== undefined) dpPatch.receive_dir = patch.receivePath;
        if (patch.closeAction !== undefined) {
          const isExit = patch.closeAction === "退出应用";
          dpPatch.close_action = isExit ? "exit" : "hide_to_tray";
          dpPatch.close_to_tray = !isExit;
        }
        if (patch.shortcuts !== undefined) dpPatch.shortcuts = patch.shortcuts;
        if (patch.localKeys !== undefined) dpPatch.local_only_keys = patch.localKeys;
        if (patch.winKey === "Command" || patch.winKey === "Control" || patch.winKey === "Option") {
          dpPatch.win_key_map = patch.winKey;
        }
        if (patch.altKey === "Option" || patch.altKey === "Command" || patch.altKey === "Control") {
          dpPatch.alt_key_map = patch.altKey;
        }
        if (Object.keys(dpPatch).length > 0) {
          void updateDesktopPrefs(dpPatch).catch(() => {});
        }
        if (patch.server !== undefined) {
          void updateServerUrl(patch.server).catch(() => {});
        }
      },
      updateDevice: (id, patch) => {
        if (patch.name !== undefined) {
          void saveDeviceRemark(id, patch.name).catch(() => {});
        }
        if (patch.quality !== undefined) {
          void selectQualityPreset(QUALITY_LABEL_TO_PRESET[patch.quality]).catch(() => {});
        }
        if (patch.virtual !== undefined) {
          setPreferVirtualDisplay(patch.virtual);
        }
      },
      assist: (code) => {
        const device = target(code);
        setOverlay({ kind: "enter-code", device });
      },
      connected: (device, viewOnly) => {
        setOverlay(null);
        // Architecture red line: NEVER enter WebView session DesktopScene in Tauri runtime.
        if (!isTauriRuntime()) {
          setRoute({ kind: "session", deviceId: device.id, viewOnly, source: route });
        }
      },
      route,
      navigate: (next) => {
        // Architecture red line: block WebView session route in Tauri desktop runtime.
        if (next.kind === "session" && isTauriRuntime()) {
          setRoute({ kind: "device", deviceId: next.deviceId });
          return;
        }
        // In Tauri desktop runtime, open/focus a dedicated UU-style child WebviewWindow for tools.
        if (
          !effectiveStandaloneTool &&
          isTauriRuntime() &&
          (next.kind === "file-transfer" ||
            next.kind === "terminal" ||
            next.kind === "port-forwarding")
        ) {
          const targetDevice =
            uiDevices.find((d) => d.id === next.deviceId) ?? target(next.deviceId);
          void openOrFocusStandaloneToolWindow(
            next.kind,
            next.deviceId,
            targetDevice.name || next.deviceId
          ).then((opened) => {
            if (!opened) {
              setRoute(next);
            }
          });
          return;
        }
        setRoute(next);
      },
      devices: uiDevices,
      favorites: uiFavorites,
      recentAssistIds,
      theme,
      setTheme,
      overlay,
      openOverlay: (next) => setOverlay(next),
      closeOverlay: () => setOverlay(null),
      startConnectDevice: (device, opts) => {
        void connectToDevice(device.id, { viewOnly: opts?.viewOnly });
      },
      addFavorite: (fav) => {
        const digits = fav.deviceCode.replace(/\D/g, "");
        void addPartnerFavorite({
          device_id: digits || fav.deviceCode,
          nine_digit_code: digits.length === 9 ? digits : null,
          name: fav.note,
          remark: fav.note,
          os: fav.os,
        }).catch(() => {});
      },
      removeFavorite: (id) => {
        void removePartnerFavorite(id).catch(() => {});
      },
      clearRecentAssist: () => {
        setRecentAssistIds([]);
        saveRecentAssistIds([]);
      },
      removeRecentAssist: (code) => {
        setRecentAssistIds((prev) => {
          const next = prev.filter((item) => item !== code);
          saveRecentAssistIds(next);
          return next;
        });
      },
    };
  }, [
    accountLabel,
    addPartnerFavorite,
    connectToDevice,
    effectiveStandaloneTool,
    overlay,
    portRulesMap,
    prefs,
    recentAssistIds,
    removePartnerFavorite,
    route,
    saveDeviceRemark,
    selectQualityPreset,
    setPreferVirtualDisplay,
    setTheme,
    store.incomingLanPair,
    theme,
    toggleAllowRemote,
    uiDevices,
    uiFavorites,
    updateDesktopPrefs,
    updateServerUrl,
  ]);

  const uiContextValue = useMemo<DesktopUiContextValue>(
    () => ({
      rawDevices: store.devices,
      getRawDevice: (deviceId: string) => store.devices.find((d) => d.device_id === deviceId),
      preferVirtualDisplay,
      setPreferVirtualDisplay,
      hostStatusState,
      hostControlledPeers,
      hostControlledSinceMs,
      outboundSessionSinceMs,
      authPolicyState,
      qualityPresetState,
      trustedClientsState,
      trustedHostsState,
      favoritesState,
      remarksState,
      assistIdentityState,
      assistTicketState,
      desktopPrefsState,
      clientLockState,
      lanPairModal,
      openLanPairModal,
      closeLanPairModal,
      lanPairIncomingHidden,
      setLanPairIncomingHidden,
      refreshDevicesList,
      refreshTrustedLists,
      recheckHostStatus,
      toggleAllowRemote,
      selectQualityPreset,
      selectAuthPolicy,
      updateServerUrl,
      syncAuthAndHydrate,
      wakeDevice,
      saveDeviceRemark,
      clearDeviceRemark,
      addPartnerFavorite,
      removePartnerFavorite,
      updateTrustedClientPerm,
      revokeTrustedClient,
      removeTrustedHostRecord,
      disconnectActiveHostSession,
      openHostPermissionSettings,
      macPermissionState,
      openMacPermissionModal,
      refreshMacPermissionStatus,
      requestMacPermissionAction,
      relaunchDesktopApp,
      updateAssistConfig,
      createAssistCodeTicket,
      revokeAssistCodeTicket,
      redeemAssistCode,
      updateDesktopPrefs,
      setClientLockPassword: setClientLockPasswordAction,
      verifyClientLockPassword: verifyClientLockPasswordAction,
      clearClientLockPassword: clearClientLockPasswordAction,
      lockClientNow: lockClientNowAction,
      connectToDevice,
      retryLastConnection,
      sendCtrlAltDel,
    }),
    [
      addPartnerFavorite,
      assistIdentityState,
      assistTicketState,
      authPolicyState,
      clearClientLockPasswordAction,
      clearDeviceRemark,
      clientLockState,
      closeLanPairModal,
      connectToDevice,
      createAssistCodeTicket,
      desktopPrefsState,
      disconnectActiveHostSession,
      favoritesState,
      hostStatusState,
      hostControlledPeers,
      hostControlledSinceMs,
      outboundSessionSinceMs,
      lanPairIncomingHidden,
      lanPairModal,
      lockClientNowAction,
      macPermissionState,
      openHostPermissionSettings,
      openLanPairModal,
      openMacPermissionModal,
      preferVirtualDisplay,
      qualityPresetState,
      recheckHostStatus,
      redeemAssistCode,
      refreshDevicesList,
      refreshMacPermissionStatus,
      refreshTrustedLists,
      relaunchDesktopApp,
      remarksState,
      removePartnerFavorite,
      removeTrustedHostRecord,
      requestMacPermissionAction,
      retryLastConnection,
      revokeAssistCodeTicket,
      revokeTrustedClient,
      saveDeviceRemark,
      selectAuthPolicy,
      selectQualityPreset,
      sendCtrlAltDel,
      setClientLockPasswordAction,
      setPreferVirtualDisplay,
      store.devices,
      syncAuthAndHydrate,
      toggleAllowRemote,
      trustedClientsState,
      trustedHostsState,
      updateAssistConfig,
      updateDesktopPrefs,
      updateServerUrl,
      updateTrustedClientPerm,
      verifyClientLockPasswordAction,
      wakeDevice,
    ]
  );

  // Standalone child tool window (`?window=file-transfer|terminal|port-forwarding&device=<id>`)
  if (effectiveStandaloneTool) {
    const toolDeviceId = effectiveStandaloneTool.deviceId;
    const target =
      uiDevices.find((d) => d.id === toolDeviceId) ??
      (toolDeviceId ? nav.target(toolDeviceId) : uiDevices[0] ?? nav.target("device"));
    const standaloneLocked = Boolean(
      clientLockState?.corrupted ||
        store.clientLock?.corrupted ||
        clientLockState?.locked ||
        store.clientLock?.locked
    );

    const renderStandaloneTool = () => {
      const rawTarget = store.devices.find((item) => item.device_id === target.id);
      const targetCaps = deriveTargetHostCapabilities(rawTarget, store, hostStatusState);
      const targetGrant = resolveTargetSessionGrant(rawTarget, store);
      if (effectiveStandaloneTool.kind === "terminal") {
        return (
          <TerminalPage
            device={target}
            nav={nav}
            hostCapabilities={targetCaps}
            sessionGrant={targetGrant}
          />
        );
      }
      if (effectiveStandaloneTool.kind === "port-forwarding") {
        return (
          <PortForwardingPage
            device={target}
            nav={nav}
            hostCapabilities={targetCaps}
            sessionGrant={targetGrant}
          />
        );
      }
      return (
        <FileTransferPage
          device={target}
          nav={nav}
          hostCapabilities={targetCaps}
          sessionGrant={targetGrant}
        />
      );
    };

    return (
      <DesktopUiContext.Provider value={uiContextValue}>
        <div
          className="h-screen w-screen overflow-hidden"
          style={{ background: "var(--lp-parchment)", color: "var(--lp-ink)" }}
          data-testid={`standalone-tool-${effectiveStandaloneTool.kind}`}
        >
          {standaloneLocked ? (
            <div
              className="lockscreen"
              role="dialog"
              aria-modal="true"
              aria-label="客户端安全锁定"
              data-testid="client-lock-overlay"
              data-corrupted={
                clientLockState?.corrupted || store.clientLock?.corrupted ? "true" : "false"
              }
            >
              <b>瞬连 LinkPulse 已锁定</b>
              <small>请先在主窗口解锁客户端后再使用远程工具。</small>
            </div>
          ) : (
            <Suspense
              fallback={
                <div className="empty" role="status">
                  正在载入工具窗口…
                </div>
              }
            >
              {renderStandaloneTool()}
            </Suspense>
          )}
        </div>
      </DesktopUiContext.Provider>
    );
  }

  // Browser-preview-only fullscreen session view; NEVER used in Tauri desktop runtime
  if (route.kind === "session" && !isTauriRuntime()) {
    const target = uiDevices.find((d) => d.id === route.deviceId) ?? uiDevices[0] ?? nav.target(route.deviceId);
    return (
      <DesktopUiContext.Provider value={uiContextValue}>
        <div className="h-screen w-screen overflow-hidden bg-background text-foreground">
          <Suspense
            fallback={
              <div className="empty" role="status">
                正在载入预览会话…
              </div>
            }
          >
            <RemoteSessionPage device={target} viewOnly={route.viewOnly} nav={nav} />
          </Suspense>
          <ConnectionOverlays nav={nav} />
        </div>
      </DesktopUiContext.Provider>
    );
  }

  const routeKey = route.kind === "device" ? `device-${route.deviceId}` : route.kind;

  const renderPage = () => {
    switch (route.kind) {
      case "device":
      case "session": {
        const target = uiDevices.find((d) => d.id === route.deviceId) ?? uiDevices[0];
        return <DeviceDetailPage device={target} nav={nav} />;
      }
      case "all-devices":
        return <AllDevicesPage nav={nav} />;
      case "start-assist":
        return <StartAssistPage nav={nav} />;
      case "favorites":
        return <FavoritesPage nav={nav} />;
      case "settings":
        return <SettingsPage nav={nav} initialTab={route.tab} />;
      case "terminal":
      case "port-forwarding":
      case "file-transfer": {
        const target =
          uiDevices.find((d) => d.id === route.deviceId) ??
          uiDevices[0] ??
          nav.target(route.deviceId);
        const rawTarget = store.devices.find((item) => item.device_id === target.id);
        const targetCaps = deriveTargetHostCapabilities(rawTarget, store, hostStatusState);
        const targetGrant = resolveTargetSessionGrant(rawTarget, store);
        if (route.kind === "terminal") {
          return (
            <TerminalPage
              device={target}
              nav={nav}
              hostCapabilities={targetCaps}
              sessionGrant={targetGrant}
            />
          );
        }
        if (route.kind === "port-forwarding") {
          return (
            <PortForwardingPage
              device={target}
              nav={nav}
              hostCapabilities={targetCaps}
              sessionGrant={targetGrant}
            />
          );
        }
        return (
          <FileTransferPage
            device={target}
            nav={nav}
            hostCapabilities={targetCaps}
            sessionGrant={targetGrant}
          />
        );
      }
      case "mobile-preview":
        return <MobilePreviewPage nav={nav} />;
      case "login":
        return <LoginAccountPage nav={nav} />;
    }
  };

  return (
    <DesktopUiContext.Provider value={uiContextValue}>
      <div className="h-screen w-screen overflow-hidden">
        <AppShell nav={nav}>
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={routeKey}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.16, ease: [0.32, 0.72, 0, 1] }}
              className="h-full w-full overflow-y-auto"
            >
              <Suspense
                fallback={
                  <div className="empty" role="status">
                    正在载入…
                  </div>
                }
              >
                {renderPage()}
              </Suspense>
            </motion.div>
          </AnimatePresence>
        </AppShell>
        <ConnectionOverlays nav={nav} />
        {macPermissionState?.is_macos && (
          <MacPermissionModal
            open={macPermissionModal.open}
            status={macPermissionState}
            autoRequestOnOpen={macPermissionModal.autoRequest}
            enableAllowRemoteOnConfirm={macPermissionModal.enableAllowRemoteOnConfirm}
            onClose={closeMacPermissionModal}
            onAutoRequestMissing={() => requestMacPermissionAction([], false)}
            onRequestPermission={(kind) => requestMacPermissionAction([kind], true)}
            onRefreshStatus={refreshMacPermissionStatus}
            onConfirmAllowRemote={async () => {
              if (macPermissionModal.enableAllowRemoteOnConfirm) {
                await applyAllowRemoteNow(true);
              }
            }}
            onRelaunchApp={relaunchDesktopApp}
          />
        )}
      </div>
    </DesktopUiContext.Provider>
  );
}

class DesktopErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[LinkPulse UI ErrorBoundary]", error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          className="h-screen w-screen flex flex-col items-center justify-center gap-4 p-6 text-center"
          style={{ background: "var(--lp-canvas)", color: "var(--lp-ink)" }}
        >
          <div className="text-[17px] font-semibold">界面出现异常，已拦截防白屏</div>
          <div className="text-[13px] max-w-md break-words" style={{ color: "var(--lp-ink-48)" }}>
            {this.state.error.message || "未知渲染异常"}
          </div>
          <button
            type="button"
            className="lp-btn lp-btn-primary lp-btn-size-md"
            onClick={() => this.setState({ error: null })}
          >
            重新加载界面
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App({
  standaloneTool,
}: {
  standaloneTool?: StandaloneToolWindowTarget | null;
} = {}) {
  return (
    <DesktopErrorBoundary>
      <MotionConfig reducedMotion="user">
        <UiKitProvider>
          <AppContent standaloneTool={standaloneTool} />
        </UiKitProvider>
      </MotionConfig>
    </DesktopErrorBoundary>
  );
}
