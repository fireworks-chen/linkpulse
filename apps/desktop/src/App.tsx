import { useEffect, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { DesktopDevices } from "./components/DesktopDevices";
import { DesktopLogin } from "./components/DesktopLogin";
import { DesktopRemoteSession } from "./components/DesktopRemoteSession";
import {
  DEFAULT_LOCAL_HOST,
  DEMO_DEVICES,
  fetchDevices,
  fetchLocalHostState,
  sendWakeOnLan,
  startRemoteSession,
  stopRemoteSession,
  updateAllowRemote,
  updateQualityPreset,
} from "./lib/tauriBridge";
import {
  QUALITY_META,
  type AppScreen,
  type DeviceInfo,
  type LocalHostState,
  type QualityPreset,
} from "./types";

function initialScreenFromUrl(): AppScreen {
  if (typeof window === "undefined") return "devices";
  const screen = new URLSearchParams(window.location.search).get("screen");
  if (screen === "login" || screen === "session" || screen === "devices") {
    return screen;
  }
  return "devices";
}

export function App() {
  const [screen, setScreen] = useState<AppScreen>(initialScreenFromUrl);
  const [devices, setDevices] = useState<DeviceInfo[]>(DEMO_DEVICES);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>("workstation");
  const [quality, setQuality] = useState<QualityPreset>("original");
  const [hostState, setHostState] = useState<LocalHostState>(DEFAULT_LOCAL_HOST);
  const [sessionViewOnly, setSessionViewOnly] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const toastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    void fetchDevices().then((loaded) => {
      if (loaded.length > 0) setDevices(loaded);
    });
    void fetchLocalHostState().then(setHostState);
  }, []);

  useEffect(() => {
    const titleMap: Record<AppScreen, string> = {
      devices: "瞬连 LinkPulse — 我的设备",
      login: "瞬连 LinkPulse — 登录",
      session: "瞬连 LinkPulse — 远程中",
    };
    document.title = titleMap[screen];
  }, [screen]);

  const showNotice = (message: string) => {
    setStatusMessage(message);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setStatusMessage("");
    }, 3200);
  };

  const selectedDevice =
    devices.find((d) => d.device_id === selectedDeviceId) ?? devices[0];

  const handleToggleAllowRemote = async () => {
    const next = !hostState.allow_remote;
    setHostState((prev) => ({ ...prev, allow_remote: next }));
    const updated = await updateAllowRemote(next);
    setHostState(updated);
  };

  const handleSelectQuality = async (next: QualityPreset) => {
    setQuality(next);
    await updateQualityPreset(next);
  };

  const handleEnterDesktop = async (viewOnly = false) => {
    const profile = QUALITY_META[quality];
    await startRemoteSession({
      target_device_id: selectedDevice.device_id,
      quality,
      view_only: viewOnly,
      virtual_display: selectedDevice.capabilities.virtual_display,
      client_width: quality === "smooth" ? 1920 : quality === "balanced" ? 2560 : 3840,
      client_height: quality === "smooth" ? 1080 : quality === "balanced" ? 1440 : 2160,
      client_fps: profile.fps,
    });
    setSessionViewOnly(viewOnly);
    setScreen("session");
  };

  const handleDisconnect = async () => {
    await stopRemoteSession();
    setScreen("devices");
  };

  const handleWakeDevice = async (device: DeviceInfo) => {
    const result = await sendWakeOnLan(device.name);
    showNotice(result);
  };

  return (
    <MotionConfig reducedMotion="user">
      {screen === "login" && <DesktopLogin onLoginSuccess={() => setScreen("devices")} />}

      {screen === "devices" && (
        <DesktopDevices
          devices={devices}
          selectedDeviceId={selectedDeviceId}
          onSelectDevice={setSelectedDeviceId}
          quality={quality}
          onSelectQuality={(q) => void handleSelectQuality(q)}
          hostState={hostState}
          onToggleAllowRemote={() => void handleToggleAllowRemote()}
          onEnterDesktop={(viewOnly) => void handleEnterDesktop(viewOnly)}
          onWakeDevice={handleWakeDevice}
          onSwitchToLogin={() => setScreen("login")}
          statusMessage={statusMessage}
          onNotify={showNotice}
        />
      )}

      {screen === "session" && (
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
