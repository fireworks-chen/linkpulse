import { useCallback, useEffect, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { DesktopDevices } from "./components/DesktopDevices";
import { DesktopLogin } from "./components/DesktopLogin";
import { DesktopRemoteSession } from "./components/DesktopRemoteSession";
import {
  DEFAULT_LOCAL_HOST,
  DEFAULT_SERVER_URL,
  DEMO_DEVICES,
  fetchAuthState,
  fetchDevices,
  fetchLocalHostState,
  fetchQualityPreset,
  fetchWinHostStatus,
  isTauriRuntime,
  logoutAccount,
  recheckWinHost,
  refreshDevices,
  saveApolloCredentials,
  saveServerUrl,
  sendWakeOnLan,
  startRemoteSession,
  stopRemoteSession,
  subscribeEngineEvents,
  updateAllowRemote,
  updateQualityPreset,
} from "./lib/tauriBridge";
import {
  QUALITY_META,
  type AppScreen,
  type AuthResponse,
  type ConnectionState,
  type DeviceInfo,
  type LocalHostState,
  type QualityPreset,
  type UserProfile,
  type WinHostStatus,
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

  const [screen, setScreen] = useState<AppScreen>(
    () => explicitScreen ?? (tauri ? "login" : "devices")
  );
  const [devices, setDevices] = useState<DeviceInfo[]>(() => (tauri ? [] : DEMO_DEVICES));
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>(() =>
    tauri ? "" : "workstation"
  );
  const [quality, setQuality] = useState<QualityPreset>("original");
  const [hostState, setHostState] = useState<LocalHostState>(DEFAULT_LOCAL_HOST);
  const [winHostStatus, setWinHostStatus] = useState<WinHostStatus | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [serverUrl, setServerUrl] = useState<string>(DEFAULT_SERVER_URL);
  const [connectionState, setConnectionState] = useState<ConnectionState>("disconnected");
  const [sessionViewOnly, setSessionViewOnly] = useState<boolean>(false);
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

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    const bootstrap = async () => {
      const [auth, host, preset, loadedDevices, winHost] = await Promise.all([
        fetchAuthState(),
        fetchLocalHostState(),
        fetchQualityPreset(),
        fetchDevices(),
        fetchWinHostStatus(),
      ]);

      if (!active) return;

      setServerUrl(auth.server_url);
      setUser(auth.user);
      setConnectionState(auth.connection_state);
      setHostState(host);
      setWinHostStatus(winHost);
      setQuality(preset);
      setDevices(loadedDevices);
      syncSelectedDevice(loadedDevices);

      if (!explicitScreen && tauri) {
        setScreen(auth.authenticated ? "devices" : "login");
      }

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
        onSessionStatus: ({ message }) => {
          showNotice(message);
        },
        onSessionEnded: ({ reason }) => {
          showNotice(reason);
        },
        onWinHostStatus: (status) => {
          setWinHostStatus(status);
        },
        onHostNotice: (message) => {
          showNotice(message);
        },
      });
    };

    void bootstrap();

    return () => {
      active = false;
      unlisten?.();
    };
  }, [explicitScreen, tauri, showNotice, syncSelectedDevice]);

  useEffect(() => {
    const titleMap: Record<AppScreen, string> = {
      devices: "瞬连 LinkPulse — 我的设备",
      login: "瞬连 LinkPulse — 登录",
      session: "瞬连 LinkPulse — 远程中",
    };
    document.title = titleMap[screen];
  }, [screen]);

  const selectedDevice =
    devices.find((d) => d.device_id === selectedDeviceId) ?? devices[0];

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
      if (tauri) {
        setDevices([]);
        setSelectedDeviceId("");
      }
      setScreen("login");
    }
  };

  const handleSaveServerUrl = async (nextUrl: string) => {
    const updated = await saveServerUrl(nextUrl);
    setServerUrl(updated.server_url);
    setUser(updated.user);
    setConnectionState(updated.connection_state);
    if (!updated.authenticated && tauri) {
      setDevices([]);
      setSelectedDeviceId("");
      setScreen("login");
    } else {
      showNotice(`控制服务器已更新：${updated.server_url}`);
    }
  };

  const handleRefreshDevices = async () => {
    try {
      const latest = await refreshDevices();
      setDevices(latest);
      syncSelectedDevice(latest);
      const onlineCount = latest.filter((d) => d.status === "online").length;
      showNotice(`设备列表已同步（${onlineCount}/${latest.length} 在线）`);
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
      showNotice(next ? "已允许本机被远程连接" : "已关闭本机被远程连接");
    } catch (err) {
      setHostState((prev) => ({ ...prev, allow_remote: !next }));
      showNotice(err instanceof Error ? err.message : "更新主机状态失败");
    }
  };

  const handleRecheckWinHost = async () => {
    try {
      const status = await recheckWinHost();
      setWinHostStatus(status);
      showNotice(status.summary);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : "检测 Windows 被控服务失败");
    }
  };

  const handleSaveApolloCredentials = async (username: string, password: string) => {
    const status = await saveApolloCredentials(username, password);
    setWinHostStatus(status);
    showNotice("Apollo 凭据已保存，免 PIN 自动配对已就绪");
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
      showNotice("当前选中为本机，请在左侧选择 Windows 被控设备发起连接");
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
        virtual_display: selectedDevice.capabilities.virtual_display,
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
        />
      )}

      {screen === "devices" && (
        <DesktopDevices
          devices={devices}
          selectedDeviceId={selectedDeviceId}
          onSelectDevice={setSelectedDeviceId}
          quality={quality}
          onSelectQuality={(q) => void handleSelectQuality(q)}
          hostState={hostState}
          winHostStatus={winHostStatus}
          user={user}
          serverUrl={serverUrl}
          connectionState={connectionState}
          onToggleAllowRemote={() => void handleToggleAllowRemote()}
          onRecheckWinHost={handleRecheckWinHost}
          onSaveApolloCredentials={handleSaveApolloCredentials}
          onSaveServerUrl={handleSaveServerUrl}
          onRefreshDevices={handleRefreshDevices}
          onEnterDesktop={(viewOnly) => void handleEnterDesktop(viewOnly)}
          onWakeDevice={handleWakeDevice}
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
    </MotionConfig>
  );
}

export default App;
