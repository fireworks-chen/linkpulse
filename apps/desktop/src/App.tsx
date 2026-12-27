import { useCallback, useEffect, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { DesktopDevices } from "./components/DesktopDevices";
import { DesktopLogin } from "./components/DesktopLogin";
import { DesktopRemoteSession } from "./components/DesktopRemoteSession";
import { LanPairConfirmDialog } from "./components/LanPairConfirmDialog";
import {
  deviceSupportsVirtualDisplay,
  loadVirtualDisplayPreference,
  negotiateStreamConfig,
  saveVirtualDisplayPreference,
} from "./lib/streamNegotiation";
import {
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  DEMO_DEVICES,
  disconnectHostSession,
  fetchAuthPolicy,
  fetchAuthState,
  fetchDevices,
  fetchHostStatus,
  fetchLocalHostState,
  fetchQualityPreset,
  isTauriRuntime,
  listTrustedClients,
  listTrustedHosts,
  logoutAccount,
  openPermissionSettings,
  recheckHost,
  refreshDevices,
  removeTrustedHost,
  respondLanPair,
  revokeClient,
  saveServerUrl,
  sendWakeOnLan,
  startRemoteSession,
  stopRemoteSession,
  subscribeEngineEvents,
  updateAllowRemote,
  updateClientPermission,
  updateQualityPreset,
} from "./lib/tauriBridge";
import {
  type AppScreen,
  type AuthResponse,
  type ConnectionState,
  type DeviceInfo,
  type DiagnosticNotice,
  type HostRuntimeStatus,
  type LanPairDecision,
  type LanPairIncomingEvent,
  type LinkPulsePermission,
  type LocalHostState,
  type NoticeTone,
  type PairedEngineClient,
  type PermissionKind,
  type QualityPreset,
  type RemoteAuthPolicy,
  type TrustedHostRecord,
  type UserProfile,
} from "./types";

const SHORT_TOAST_MAX_CHARS = 64;
const DIAGNOSTIC_KEYWORD_RE =
  /原始错误|防火墙|被拒绝|连接超时|失败|无法连接|无法开启|拦截|未安装|未启动|不支持|中间人|缺少|未授权|权限不足/;

function explicitScreenFromUrl(): AppScreen | null {
  if (typeof window === "undefined") return null;
  const screen = new URLSearchParams(window.location.search).get("screen");
  if (screen === "login" || screen === "session" || screen === "devices") {
    return screen;
  }
  return null;
}

function formatNowTimestamp(): string {
  const now = new Date();
  return [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
}

function isHostGateBlocked(status: HostRuntimeStatus | null): boolean {
  if (!status) return false;
  return (
    status.support_level === "unsupported" ||
    status.support_level === "controller_only_fallback" ||
    status.degradation === "unsupported_hardware_or_os"
  );
}

function reconcileHostAllowRemote(
  host: LocalHostState,
  status: HostRuntimeStatus | null
): LocalHostState {
  if (!status) return host;
  const effective = !isHostGateBlocked(status) && host.allow_remote && status.allow_remote;
  if (effective === host.allow_remote) return host;
  return { ...host, allow_remote: effective };
}

export function App() {
  const tauri = isTauriRuntime();
  const explicitScreen = explicitScreenFromUrl();

  // Zero login wall: launch directly into "devices" (LAN-first) unless URL overrides it.
  const [screen, setScreen] = useState<AppScreen>(() => explicitScreen ?? "devices");
  const [devices, setDevices] = useState<DeviceInfo[]>(() => (tauri ? [] : DEMO_DEVICES));
  const [trustedHosts, setTrustedHosts] = useState<TrustedHostRecord[]>([]);
  const [trustedClients, setTrustedClients] = useState<PairedEngineClient[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>(() =>
    tauri ? "" : "workstation"
  );
  // Align default initial quality with Route A backend storage default ("balanced").
  const [quality, setQuality] = useState<QualityPreset>("balanced");
  const [preferVirtualDisplay, setPreferVirtualDisplay] = useState<boolean>(() =>
    loadVirtualDisplayPreference()
  );
  const [hostState, setHostState] = useState<LocalHostState>(() =>
    tauri ? { ...DEFAULT_LOCAL_HOST, allow_remote: false } : DEFAULT_LOCAL_HOST
  );
  const [hostRuntimeStatus, setHostRuntimeStatus] = useState<HostRuntimeStatus | null>(null);
  const [togglingAllowRemote, setTogglingAllowRemote] = useState(false);
  const [authPolicy, setAuthPolicy] = useState<RemoteAuthPolicy>("lan_local_trust");
  const [user, setUser] = useState<UserProfile | null>(null);
  const [serverUrl, setServerUrl] = useState<string>(DEFAULT_SERVER_URL);
  const [connectionState, setConnectionState] = useState<ConnectionState>("disconnected");
  const [sessionViewOnly, setSessionViewOnly] = useState<boolean>(false);
  const [sessionVirtualDisplay, setSessionVirtualDisplay] = useState<boolean>(false);
  const [incomingPairRequest, setIncomingPairRequest] = useState<LanPairIncomingEvent | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [diagnosticNotice, setDiagnosticNotice] = useState<DiagnosticNotice | null>(null);

  const toastTimerRef = useRef<number | null>(null);
  const diagnosticSeqRef = useRef<number>(0);
  const togglingAllowRemoteRef = useRef<boolean>(false);
  const hostRuntimeStatusRef = useRef<HostRuntimeStatus | null>(null);

  const effectiveAllowRemote = hostRuntimeStatus
    ? !isHostGateBlocked(hostRuntimeStatus) &&
      hostState.allow_remote &&
      hostRuntimeStatus.allow_remote
    : hostState.allow_remote;

  const effectiveAllowRemoteRef = useRef<boolean>(effectiveAllowRemote);
  effectiveAllowRemoteRef.current = effectiveAllowRemote;
  hostRuntimeStatusRef.current = hostRuntimeStatus;

  const showToast = useCallback((message: string) => {
    setStatusMessage(message);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setStatusMessage("");
      toastTimerRef.current = null;
    }, 3400);
  }, []);

  const showDiagnostic = useCallback(
    (payload: { tone: NoticeTone; title: string; message: string }) => {
      if (toastTimerRef.current) {
        window.clearTimeout(toastTimerRef.current);
        toastTimerRef.current = null;
      }
      setStatusMessage("");
      setDiagnosticNotice({
        id: ++diagnosticSeqRef.current,
        tone: payload.tone,
        title: payload.title,
        message: payload.message,
        timestamp: formatNowTimestamp(),
      });
    },
    []
  );

  const showNotice = useCallback(
    (message: string, opts?: { tone?: NoticeTone; title?: string }) => {
      const trimmed = message.trim();
      if (!trimmed) return;
      const tone = opts?.tone;
      const isDiagnostic =
        tone === "error" ||
        tone === "warning" ||
        trimmed.length > SHORT_TOAST_MAX_CHARS ||
        trimmed.includes("\n") ||
        DIAGNOSTIC_KEYWORD_RE.test(trimmed);

      if (isDiagnostic) {
        const resolvedTone: NoticeTone =
          tone ??
          (/失败|被拒绝|连接超时|原始错误|防火墙|无法连接|中间人/.test(trimmed)
            ? "error"
            : "warning");
        showDiagnostic({
          tone: resolvedTone,
          title:
            opts?.title ??
            (resolvedTone === "error"
              ? "诊断错误提示"
              : resolvedTone === "warning"
                ? "状态诊断提示"
                : "详细信息"),
          message: trimmed,
        });
      } else {
        showToast(trimmed);
      }
    },
    [showDiagnostic, showToast]
  );

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const syncSelectedDevice = useCallback((nextDevices: DeviceInfo[]) => {
    setSelectedDeviceId((prev) => {
      if (nextDevices.some((d) => d.device_id === prev)) {
        return prev;
      }
      return nextDevices[0]?.device_id ?? "";
    });
  }, []);

  const reloadTrustLists = useCallback(async () => {
    const [clients, hosts] = await Promise.all([
      listTrustedClients().catch(() => [] as PairedEngineClient[]),
      listTrustedHosts().catch(() => [] as TrustedHostRecord[]),
    ]);
    setTrustedClients(clients);
    setTrustedHosts(hosts);
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    const bootstrap = async () => {
      try {
        const [auth, host, preset, loadedDevices, hostStatus, clients, hosts, policy] =
          await Promise.all([
            fetchAuthState(),
            fetchLocalHostState(),
            fetchQualityPreset(),
            fetchDevices(),
            fetchHostStatus().catch(() => null),
            listTrustedClients().catch(() => [] as PairedEngineClient[]),
            listTrustedHosts().catch(() => [] as TrustedHostRecord[]),
            fetchAuthPolicy().catch(() => "lan_local_trust" as RemoteAuthPolicy),
          ]);

        if (!active) return;

        setServerUrl(auth.server_url);
        setUser(auth.authenticated ? auth.user : null);
        setConnectionState(auth.connection_state);
        setHostRuntimeStatus(hostStatus);
        setHostState(reconcileHostAllowRemote(host, hostStatus));
        setTrustedClients(clients);
        setTrustedHosts(hosts);
        setAuthPolicy(policy);
        setQuality(preset);
        setDevices(loadedDevices);
        syncSelectedDevice(loadedDevices);

        const cleanup = await subscribeEngineEvents({
          onDevicesUpdated: (updated) => {
            if (!active) return;
            setDevices(updated);
            syncSelectedDevice(updated);
          },
          onHostStateUpdated: (updatedHost) => {
            if (!active) return;
            setHostState(reconcileHostAllowRemote(updatedHost, hostRuntimeStatusRef.current));
          },
          onConnectionStateChanged: (state) => {
            if (!active) return;
            setConnectionState(state);
          },
          onWolExecuted: ({ target_device_id, mac_address }) => {
            if (!active) return;
            showToast(`已为 ${target_device_id} (${mac_address}) 广播局域网 WOL 魔术包`);
          },
          onSessionStatus: ({ phase, message }) => {
            if (!active) return;
            if (phase === "virtual_display_on") {
              setPreferVirtualDisplay(true);
              saveVirtualDisplayPreference(true);
            } else if (phase === "virtual_display_off") {
              setPreferVirtualDisplay(false);
              saveVirtualDisplayPreference(false);
            }
            showNotice(message, { title: "连接状态提示" });
          },
          onSessionEnded: ({ reason }) => {
            if (!active) return;
            showNotice(reason, { title: "远程会话已结束" });
          },
          onHostRuntimeStatus: (status) => {
            if (!active) return;
            setHostRuntimeStatus(status);
            setHostState((prev) => reconcileHostAllowRemote(prev, status));
          },
          onHostNotice: (message) => {
            if (!active) return;
            showNotice(message, { title: "本机被控提示" });
          },
          onLanPairIncoming: (request) => {
            if (!active) return;
            setIncomingPairRequest(request);
          },
        });

        // Guard unmount race: if unmounted while `await subscribeEngineEvents(...)` was in flight,
        // immediately tear down all 9 registered Tauri IPC listeners to prevent leaks.
        if (!active) {
          cleanup();
          return;
        }
        unlisten = cleanup;
      } catch (err) {
        if (!active) return;
        showDiagnostic({
          tone: "error",
          title: "初始化桌面端状态失败",
          message: err instanceof Error ? err.message : "无法初始化本地引擎状态",
        });
      }
    };

    void bootstrap();

    return () => {
      active = false;
      unlisten?.();
      unlisten = undefined;
    };
  }, [showDiagnostic, showNotice, showToast, syncSelectedDevice]);

  useEffect(() => {
    const titleMap: Record<AppScreen, string> = {
      devices: "瞬连 LinkPulse — 我的设备",
      login: "瞬连 LinkPulse — 登录账号",
      session: "瞬连 LinkPulse — 远程中",
    };
    document.title = titleMap[screen];
  }, [screen]);

  const selectedDevice = devices.find((d) => d.device_id === selectedDeviceId) ?? devices[0];

  const handleLoginSuccess = useCallback(
    async (auth?: AuthResponse) => {
      if (auth) {
        setUser(auth.user);
        setConnectionState(tauri ? "connecting" : "connected");
      }
      setScreen("devices");
      try {
        const latest = await refreshDevices();
        setDevices(latest);
        syncSelectedDevice(latest);
      } catch {
        const cached = await fetchDevices();
        setDevices(cached);
        syncSelectedDevice(cached);
      }
    },
    [syncSelectedDevice, tauri]
  );

  const handleBackToDevices = useCallback(() => {
    setScreen("devices");
  }, []);

  const handleLogout = async () => {
    try {
      await logoutAccount();
    } finally {
      setUser(null);
      setConnectionState("disconnected");
      const localDevices = await fetchDevices().catch(() => [] as DeviceInfo[]);
      setDevices(localDevices);
      syncSelectedDevice(localDevices);
      showToast("已退出瞬连账号，当前以局域网本地信任模式继续运行");
    }
  };

  const handleSaveServerUrl = useCallback(
    async (nextUrl: string) => {
      const updated = await saveServerUrl(nextUrl);
      setServerUrl(updated.server_url);
      setUser(updated.authenticated ? updated.user : null);
      setConnectionState(updated.connection_state);
      showToast(`控制服务器已更新：${updated.server_url}`);
    },
    [showToast]
  );

  const handleRefreshDevices = async () => {
    try {
      const latest = await refreshDevices();
      setDevices(latest);
      syncSelectedDevice(latest);
      await reloadTrustLists();
      const onlineCount = latest.filter((d) => d.status === "online").length;
      showToast(`设备列表已刷新（${onlineCount}/${latest.length} 在线）`);
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "刷新设备列表失败",
        message: err instanceof Error ? err.message : "刷新设备失败",
      });
    }
  };

  const handlePairedHost = useCallback(
    async (record: TrustedHostRecord) => {
      await reloadTrustLists();
      const latest = await refreshDevices().catch(() =>
        fetchDevices().catch(() => [] as DeviceInfo[])
      );
      setDevices(latest);
      if (latest.some((d) => d.device_id === record.device_id)) {
        setSelectedDeviceId(record.device_id);
      } else {
        syncSelectedDevice(latest);
      }
      setDiagnosticNotice(null);
      showToast(`已成功配对并选中设备：${record.name}`);
    },
    [reloadTrustLists, showToast, syncSelectedDevice]
  );

  const handleToggleAllowRemote = useCallback(async () => {
    if (togglingAllowRemoteRef.current) return;
    togglingAllowRemoteRef.current = true;
    setTogglingAllowRemote(true);

    const targetAllow = !effectiveAllowRemoteRef.current;

    try {
      const updated = await updateAllowRemote(targetAllow);
      const status = await fetchHostStatus().catch(() => null);

      if (status) {
        setHostRuntimeStatus(status);
        const gateBlocked = isHostGateBlocked(status);
        const realAllow = !gateBlocked && updated.allow_remote && status.allow_remote;

        if (targetAllow && !realAllow) {
          // Backend gate rejected enabling remote hosting (e.g. unsupported macOS / Intel Mac).
          // Keep frontend strictly aligned with backend truth and roll back engine flag if needed.
          let syncedHost: LocalHostState = { ...updated, allow_remote: false };
          if (updated.allow_remote) {
            const reverted = await updateAllowRemote(false).catch(() => null);
            if (reverted) {
              syncedHost = { ...reverted, allow_remote: false };
            }
          }
          setHostState(syncedHost);
          showDiagnostic({
            tone: "warning",
            title: "无法开启本机被控",
            message:
              status.summary ||
              "当前设备不满足被控基线或被系统门禁拒绝，已保持「仅主控模式」。",
          });
          return;
        }

        setHostState({ ...updated, allow_remote: realAllow });

        if (targetAllow) {
          if (!status.engine_running || status.missing_permissions.length > 0) {
            showDiagnostic({
              tone: "warning",
              title: status.engine_running
                ? "已开启本机被控（仅观看模式）"
                : "本机被控尚未就绪",
              message:
                status.summary ||
                "当前缺少系统权限或被控服务未运行，请在「偏好设置」中授权并重新检测。",
            });
          } else {
            setDiagnosticNotice(null);
            showToast("已允许本机被远程连接");
          }
        } else if (realAllow) {
          showDiagnostic({
            tone: "warning",
            title: "本机被控状态未关闭",
            message: status.summary || "后端仍保持被控开启状态，请在「偏好设置」中检查。",
          });
        } else {
          showToast("已关闭本机被远程并停止被控服务");
        }
      } else {
        setHostState(updated);
        if (targetAllow && !updated.allow_remote) {
          showDiagnostic({
            tone: "warning",
            title: "无法开启本机被控",
            message: "后端未开启本机被控服务，请在「偏好设置」中重新检测本机状态。",
          });
        } else {
          showToast(
            updated.allow_remote ? "已允许本机被远程连接" : "已关闭本机被远程并停止被控服务"
          );
        }
      }
    } catch (err) {
      const [realHost, realStatus] = await Promise.all([
        fetchLocalHostState().catch(() => null),
        fetchHostStatus().catch(() => null),
      ]);
      if (realStatus) {
        setHostRuntimeStatus(realStatus);
      }
      if (realHost) {
        setHostState(reconcileHostAllowRemote(realHost, realStatus));
      }
      showDiagnostic({
        tone: "error",
        title: "更新本机被控状态失败",
        message: err instanceof Error ? err.message : "更新本机被控状态失败",
      });
    } finally {
      togglingAllowRemoteRef.current = false;
      setTogglingAllowRemote(false);
    }
  }, [showDiagnostic, showToast]);

  const handleRecheckHost = async () => {
    try {
      const status = await recheckHost();
      setHostRuntimeStatus(status);
      setHostState((prev) => reconcileHostAllowRemote(prev, status));
      await reloadTrustLists();
      showNotice(status.summary, {
        tone:
          isHostGateBlocked(status) || status.missing_permissions.length > 0
            ? "warning"
            : "info",
        title: "本机被控检测结果",
      });
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "检测本机被控服务失败",
        message: err instanceof Error ? err.message : "检测本机被控服务失败",
      });
    }
  };

  const handleUpdateClientPermission = async (
    uuid: string,
    permission: LinkPulsePermission,
    alwaysUseVirtualDisplay: boolean
  ) => {
    try {
      await updateClientPermission(uuid, permission, alwaysUseVirtualDisplay);
      await reloadTrustLists();
      showToast(permission.input_mouse ? "已更新为完整控制权限" : "已切换为仅观看权限");
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "更新设备权限失败",
        message: err instanceof Error ? err.message : "更新设备权限失败",
      });
    }
  };

  const handleRevokeClient = async (uuid: string) => {
    try {
      await revokeClient(uuid);
      await reloadTrustLists();
      showToast("已解除信任并断开该设备连接");
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "解除设备信任失败",
        message: err instanceof Error ? err.message : "解除设备信任失败",
      });
    }
  };

  const handleRemoveTrustedHost = async (deviceId: string) => {
    try {
      await removeTrustedHost(deviceId);
      await reloadTrustLists();
      const latest = await fetchDevices();
      setDevices(latest);
      syncSelectedDevice(latest);
      showToast("已从本机信任列表移除该主机");
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "移除信任主机失败",
        message: err instanceof Error ? err.message : "移除信任主机失败",
      });
    }
  };

  const handleDisconnectHostSession = async (uuid: string | null) => {
    try {
      await disconnectHostSession(uuid);
      const status = await fetchHostStatus().catch(() => null);
      if (status) {
        setHostRuntimeStatus(status);
      }
      showToast("已断开当前远程连接");
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "断开远程连接失败",
        message: err instanceof Error ? err.message : "断开远程连接失败",
      });
    }
  };

  const handleOpenPermissionSettings = async (kind: PermissionKind) => {
    try {
      await openPermissionSettings(kind);
      showToast("已打开系统隐私设置，请授权后返回点击「重新检测」");
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "打开系统权限设置失败",
        message: err instanceof Error ? err.message : "打开系统权限设置失败",
      });
    }
  };

  const handleRespondLanPair = async (requestId: string, decision: LanPairDecision) => {
    try {
      await respondLanPair(requestId, decision);
      await reloadTrustLists();
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "处理局域网配对请求失败",
        message: err instanceof Error ? err.message : "处理局域网配对请求失败",
      });
    }
  };

  const handleSelectQuality = async (next: QualityPreset) => {
    setQuality(next);
    try {
      await updateQualityPreset(next);
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: "保存画质预设失败",
        message: err instanceof Error ? err.message : "保存画质预设失败",
      });
    }
  };

  const handleToggleVirtualDisplay = useCallback(
    (enabled: boolean) => {
      setPreferVirtualDisplay(enabled);
      saveVirtualDisplayPreference(enabled);
      showToast(enabled ? "已开启 SudoVDA 虚拟屏（Windows 主机生效）" : "已切换为默认物理显示器");
    },
    [showToast]
  );

  const handleEnterDesktop = async (viewOnly = false) => {
    if (!selectedDevice) return;
    if (selectedDevice.is_self && tauri) {
      showToast("当前选中为本机，请在左侧选择其他远程设备发起连接");
      return;
    }
    if (selectedDevice.allow_remote === false) {
      showDiagnostic({
        tone: "warning",
        title: `无法连接 ${selectedDevice.name}`,
        message: "目标设备已关闭「允许本机被远程」，请在目标主机开启后重试。",
      });
      return;
    }

    const negotiated = negotiateStreamConfig(quality, selectedDevice);
    const effectiveVirtualDisplay =
      deviceSupportsVirtualDisplay(selectedDevice) && preferVirtualDisplay;

    try {
      if (tauri) {
        showToast(
          `正在连接 ${selectedDevice.name}（${negotiated.width}×${negotiated.height} @ ${negotiated.fps} FPS）…`
        );
      }
      const descriptor = await startRemoteSession({
        target_device_id: selectedDevice.device_id,
        quality,
        view_only: viewOnly,
        // Default to physical desktop capture (preferVirtualDisplay=false) so attached monitors
        // never open onto a blank secondary virtual screen; users can opt in explicitly for Windows.
        virtual_display: effectiveVirtualDisplay,
        client_width: negotiated.width,
        client_height: negotiated.height,
        client_fps: negotiated.fps,
      });
      setSessionViewOnly(viewOnly);
      setSessionVirtualDisplay(descriptor.virtual_display);
      setDiagnosticNotice(null);
      if (tauri && descriptor.backend !== "headless_prototype") {
        // Architectural redline: real video streams render ONLY in the pure-native GPU window,
        // never inside the Tauri WebView. Keep main window on devices screen.
        showToast(
          `原生 GPU 串流窗口已启动 · ${selectedDevice.name}（${negotiated.width}×${negotiated.height} ${negotiated.fps} FPS）`
        );
      } else {
        setScreen("session");
      }
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: `连接 ${selectedDevice.name} 失败`,
        message: err instanceof Error ? err.message : "发起远程会话失败",
      });
    }
  };

  const handleDisconnect = async () => {
    await stopRemoteSession();
    setScreen("devices");
  };

  const handleWakeDevice = async (device: DeviceInfo) => {
    try {
      const result = await sendWakeOnLan(device.device_id);
      showNotice(result.message, { title: "局域网唤醒状态" });
    } catch (err) {
      showDiagnostic({
        tone: "error",
        title: `唤醒 ${device.name} 失败`,
        message: err instanceof Error ? err.message : "发送局域网唤醒包失败",
      });
    }
  };

  return (
    <MotionConfig reducedMotion="user">
      {screen === "login" && (
        <DesktopLogin
          serverUrl={serverUrl}
          onSaveServerUrl={handleSaveServerUrl}
          onLoginSuccess={handleLoginSuccess}
          onBackToDevices={handleBackToDevices}
        />
      )}

      {screen === "devices" && (
        <DesktopDevices
          devices={devices}
          trustedHosts={trustedHosts}
          trustedClients={trustedClients}
          selectedDeviceId={selectedDeviceId}
          onSelectDevice={setSelectedDeviceId}
          quality={quality}
          onSelectQuality={(q) => void handleSelectQuality(q)}
          preferVirtualDisplay={preferVirtualDisplay}
          onToggleVirtualDisplay={handleToggleVirtualDisplay}
          hostState={hostState}
          hostRuntimeStatus={hostRuntimeStatus}
          effectiveAllowRemote={effectiveAllowRemote}
          togglingAllowRemote={togglingAllowRemote}
          authPolicy={authPolicy}
          user={user}
          serverUrl={serverUrl}
          connectionState={connectionState}
          onToggleAllowRemote={() => void handleToggleAllowRemote()}
          onRecheckHost={handleRecheckHost}
          onRefreshTrustedClients={reloadTrustLists}
          onUpdateClientPermission={handleUpdateClientPermission}
          onRevokeClient={handleRevokeClient}
          onRemoveTrustedHost={handleRemoveTrustedHost}
          onDisconnectHostSession={handleDisconnectHostSession}
          onOpenPermissionSettings={handleOpenPermissionSettings}
          onSaveServerUrl={handleSaveServerUrl}
          onRefreshDevices={handleRefreshDevices}
          onPairedHost={handlePairedHost}
          onEnterDesktop={(viewOnly) => void handleEnterDesktop(viewOnly)}
          onWakeDevice={handleWakeDevice}
          onOpenLogin={() => setScreen("login")}
          onLogout={handleLogout}
          statusMessage={statusMessage}
          diagnosticNotice={diagnosticNotice}
          onDismissDiagnostic={() => setDiagnosticNotice(null)}
          onNotify={showNotice}
        />
      )}

      {screen === "session" && selectedDevice && (
        <DesktopRemoteSession
          device={selectedDevice}
          quality={quality}
          viewOnly={sessionViewOnly}
          virtualDisplay={sessionVirtualDisplay}
          onChangeQuality={(q) => void handleSelectQuality(q)}
          onDisconnect={() => void handleDisconnect()}
        />
      )}

      <LanPairConfirmDialog
        request={incomingPairRequest}
        onRespond={handleRespondLanPair}
        onDismiss={() => setIncomingPairRequest(null)}
      />
    </MotionConfig>
  );
}

export default App;
