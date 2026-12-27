import { useCallback, useEffect, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { DesktopDevices } from "./components/DesktopDevices";
import { DesktopLogin } from "./components/DesktopLogin";
import { DesktopRemoteSession } from "./components/DesktopRemoteSession";
import { LanPairConfirmDialog } from "./components/LanPairConfirmDialog";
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
  QUALITY_META,
  type AppScreen,
  type AuthResponse,
  type ConnectionState,
  type DeviceInfo,
  type HostRuntimeStatus,
  type LanPairDecision,
  type LanPairIncomingEvent,
  type LinkPulsePermission,
  type LocalHostState,
  type PairedEngineClient,
  type PermissionKind,
  type QualityPreset,
  type RemoteAuthPolicy,
  type TrustedHostRecord,
  type UserProfile,
} from "./types";

function explicitScreenFromUrl(): AppScreen | null {
  if (typeof window === "undefined") return null;
  const screen = new URLSearchParams(window.location.search).get("screen");
  if (screen === "login" || screen === "session" || screen === "devices") {
    return screen;
  }
  return null;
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
  const [quality, setQuality] = useState<QualityPreset>("balanced");
  const [virtualDisplay, setVirtualDisplay] = useState<boolean>(false);
  const [hostState, setHostState] = useState<LocalHostState>(DEFAULT_LOCAL_HOST);
  const [hostRuntimeStatus, setHostRuntimeStatus] = useState<HostRuntimeStatus | null>(null);
  const [authPolicy, setAuthPolicy] = useState<RemoteAuthPolicy>("lan_local_trust");
  const [user, setUser] = useState<UserProfile | null>(null);
  const [serverUrl, setServerUrl] = useState<string>(DEFAULT_SERVER_URL);
  const [connectionState, setConnectionState] = useState<ConnectionState>("disconnected");
  const [sessionViewOnly, setSessionViewOnly] = useState<boolean>(false);
  const [incomingPairRequest, setIncomingPairRequest] = useState<LanPairIncomingEvent | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const toastTimerRef = useRef<number | null>(null);

  const showNotice = useCallback((message: string) => {
    setStatusMessage(message);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setStatusMessage("");
    }, 3400);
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
      setHostState(host);
      setHostRuntimeStatus(hostStatus);
      setTrustedClients(clients);
      setTrustedHosts(hosts);
      setAuthPolicy(policy);
      setQuality(preset);
      setDevices(loadedDevices);
      syncSelectedDevice(loadedDevices);

      unlisten = await subscribeEngineEvents({
        onDevicesUpdated: (updated) => {
          setDevices(updated);
          syncSelectedDevice(updated);
        },
        onHostStateUpdated: (updatedHost) => {
          setHostState(updatedHost);
        },
        onConnectionStateChanged: (state) => {
          setConnectionState(state);
        },
        onWolExecuted: ({ target_device_id, mac_address }) => {
          showNotice(`已为 ${target_device_id} (${mac_address}) 广播局域网 WOL 魔术包`);
        },
        onSessionStatus: ({ phase, message }) => {
          if (phase === "virtual_display_on") {
            setVirtualDisplay(true);
          } else if (phase === "virtual_display_off") {
            setVirtualDisplay(false);
          }
          showNotice(message);
        },
        onSessionEnded: ({ reason }) => {
          showNotice(reason);
        },
        onHostRuntimeStatus: (status) => {
          setHostRuntimeStatus(status);
        },
        onHostNotice: (message) => {
          showNotice(message);
        },
        onLanPairIncoming: (request) => {
          setIncomingPairRequest(request);
        },
      });
    };

    void bootstrap();

    return () => {
      active = false;
      unlisten?.();
    };
  }, [showNotice, syncSelectedDevice]);

  useEffect(() => {
    const titleMap: Record<AppScreen, string> = {
      devices: "瞬连 LinkPulse — 我的设备",
      login: "瞬连 LinkPulse — 登录账号",
      session: "瞬连 LinkPulse — 远程中",
    };
    document.title = titleMap[screen];
  }, [screen]);

  const selectedDevice = devices.find((d) => d.device_id === selectedDeviceId) ?? devices[0];

  const handleLoginSuccess = async (auth?: AuthResponse) => {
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
  };

  const handleLogout = async () => {
    try {
      await logoutAccount();
    } finally {
      setUser(null);
      setConnectionState("disconnected");
      const localDevices = await fetchDevices().catch(() => [] as DeviceInfo[]);
      setDevices(localDevices);
      syncSelectedDevice(localDevices);
      showNotice("已退出瞬连账号，当前以局域网本地信任模式继续运行");
    }
  };

  const handleSaveServerUrl = async (nextUrl: string) => {
    const updated = await saveServerUrl(nextUrl);
    setServerUrl(updated.server_url);
    setUser(updated.authenticated ? updated.user : null);
    setConnectionState(updated.connection_state);
    showNotice(`控制服务器已更新：${updated.server_url}`);
  };

  const handleRefreshDevices = async () => {
    try {
      const latest = await refreshDevices();
      setDevices(latest);
      syncSelectedDevice(latest);
      await reloadTrustLists();
      const onlineCount = latest.filter((d) => d.status === "online").length;
      showNotice(`设备列表已刷新（${onlineCount}/${latest.length} 在线）`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "刷新设备失败");
    }
  };

  const handleToggleAllowRemote = async () => {
    const next = !hostState.allow_remote;
    setHostState((prev) => ({ ...prev, allow_remote: next }));
    try {
      const updated = await updateAllowRemote(next);
      setHostState(updated);
      const status = await fetchHostStatus().catch(() => null);
      if (status) {
        setHostRuntimeStatus(status);
      }
      showNotice(next ? "已允许本机被远程连接" : "已关闭本机被远程并停止被控服务");
    } catch (err) {
      setHostState((prev) => ({ ...prev, allow_remote: !next }));
      showNotice(err instanceof Error ? err.message : "更新本机被控状态失败");
    }
  };

  const handleRecheckHost = async () => {
    try {
      const status = await recheckHost();
      setHostRuntimeStatus(status);
      await reloadTrustLists();
      showNotice(status.summary);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "检测本机被控服务失败");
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
      showNotice(permission.input_mouse ? "已更新为完整控制权限" : "已切换为仅观看权限");
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "更新设备权限失败");
    }
  };

  const handleRevokeClient = async (uuid: string) => {
    try {
      await revokeClient(uuid);
      await reloadTrustLists();
      showNotice("已解除信任并断开该设备连接");
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "解除设备信任失败");
    }
  };

  const handleRemoveTrustedHost = async (deviceId: string) => {
    try {
      await removeTrustedHost(deviceId);
      await reloadTrustLists();
      const latest = await fetchDevices();
      setDevices(latest);
      syncSelectedDevice(latest);
      showNotice("已从本机信任列表移除该主机");
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "移除信任主机失败");
    }
  };

  const handleDisconnectHostSession = async (uuid: string | null) => {
    try {
      await disconnectHostSession(uuid);
      const status = await fetchHostStatus().catch(() => null);
      if (status) {
        setHostRuntimeStatus(status);
      }
      showNotice("已断开当前远程连接");
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "断开远程连接失败");
    }
  };

  const handleOpenPermissionSettings = async (kind: PermissionKind) => {
    try {
      await openPermissionSettings(kind);
      showNotice("已打开系统隐私设置，请授权后返回点击「重新检测」");
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "打开系统权限设置失败");
    }
  };

  const handleRespondLanPair = async (requestId: string, decision: LanPairDecision) => {
    try {
      await respondLanPair(requestId, decision);
      await reloadTrustLists();
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "处理局域网配对请求失败");
    }
  };

  const handleSelectQuality = async (next: QualityPreset) => {
    setQuality(next);
    try {
      await updateQualityPreset(next);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "保存画质预设失败");
    }
  };

  const handleEnterDesktop = async (viewOnly = false) => {
    if (!selectedDevice) return;
    if (selectedDevice.is_self && tauri) {
      showNotice("当前选中为本机，请在左侧选择其他远程设备发起连接");
      return;
    }
    if (selectedDevice.allow_remote === false) {
      showNotice("目标设备已关闭「允许本机被远程」");
      return;
    }

    const profile = QUALITY_META[quality];
    try {
      if (tauri) {
        showNotice(`正在连接 ${selectedDevice.name}…`);
      }
      const descriptor = await startRemoteSession({
        target_device_id: selectedDevice.device_id,
        quality,
        view_only: viewOnly,
        // Default to physical desktop capture (virtualDisplay=false) so attached monitors never
        // open onto a blank secondary virtual screen; users can opt-in explicitly per connection.
        virtual_display: Boolean(virtualDisplay && selectedDevice.capabilities.virtual_display),
        client_width: quality === "smooth" ? 1920 : quality === "balanced" ? 2560 : 3840,
        client_height: quality === "smooth" ? 1080 : quality === "balanced" ? 1440 : 2160,
        client_fps: profile.fps,
      });
      setSessionViewOnly(viewOnly);
      if (tauri && descriptor.backend !== "headless_prototype") {
        // Architectural redline: real video streams render ONLY in the pure-native GPU window,
        // never inside the Tauri WebView. Keep main window on devices screen.
        showNotice(`原生 GPU 串流窗口已启动 · ${selectedDevice.name}`);
      } else {
        setScreen("session");
      }
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "发起远程会话失败");
    }
  };

  const handleDisconnect = async () => {
    await stopRemoteSession();
    setScreen("devices");
  };

  const handleWakeDevice = async (device: DeviceInfo) => {
    try {
      const result = await sendWakeOnLan(device.device_id);
      showNotice(result.message);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "发送局域网唤醒包失败");
    }
  };

  return (
    <MotionConfig reducedMotion="user">
      {screen === "login" && (
        <DesktopLogin
          serverUrl={serverUrl}
          onSaveServerUrl={handleSaveServerUrl}
          onLoginSuccess={(auth) => void handleLoginSuccess(auth)}
          onBackToDevices={() => setScreen("devices")}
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
          virtualDisplay={virtualDisplay}
          onToggleVirtualDisplay={setVirtualDisplay}
          hostState={hostState}
          hostRuntimeStatus={hostRuntimeStatus}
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
          onEnterDesktop={(viewOnly) => void handleEnterDesktop(viewOnly)}
          onWakeDevice={handleWakeDevice}
          onOpenLogin={() => setScreen("login")}
          onLogout={handleLogout}
          statusMessage={statusMessage}
          onNotify={showNotice}
        />
      )}

      {screen === "session" && selectedDevice && (
        <DesktopRemoteSession
          device={selectedDevice}
          quality={quality}
          viewOnly={sessionViewOnly}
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
