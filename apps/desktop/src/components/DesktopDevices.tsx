import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
} from "react";
import { AnimatePresence, motion } from "motion/react";
import userAvatar from "../assets/user_avatar.jpg";
import win11Wallpaper from "../assets/win11_bloom_wallpaper.jpg";
import {
  deviceSupportsVirtualDisplay,
  negotiateStreamConfig,
  readLocalDisplayMetrics,
} from "../lib/streamNegotiation";
import {
  QUALITY_META,
  type ConnectionState,
  type DeviceInfo,
  type DiagnosticNotice,
  type HostRuntimeStatus,
  type LinkPulsePermission,
  type LocalHostState,
  type PairedEngineClient,
  type PermissionKind,
  type QualityPreset,
  type RemoteAuthPolicy,
  type TrustedHostRecord,
  type UserProfile,
} from "../types";
import { BrandMark, DeviceOsIcon } from "./BrandMark";
import { DiagnosticBanner } from "./DiagnosticBanner";
import { LanPairAddDialog } from "./LanPairAddDialog";
import { SettingsDialog } from "./SettingsDialog";
import { TrafficLights } from "./TrafficLights";

interface DesktopDevicesProps {
  devices: DeviceInfo[];
  trustedHosts: TrustedHostRecord[];
  trustedClients: PairedEngineClient[];
  selectedDeviceId: string;
  onSelectDevice: (deviceId: string) => void;
  quality: QualityPreset;
  onSelectQuality: (quality: QualityPreset) => void;
  preferVirtualDisplay: boolean;
  onToggleVirtualDisplay: (enabled: boolean) => void;
  hostState: LocalHostState;
  hostRuntimeStatus: HostRuntimeStatus | null;
  effectiveAllowRemote: boolean;
  togglingAllowRemote: boolean;
  authPolicy: RemoteAuthPolicy;
  user: UserProfile | null;
  serverUrl: string;
  connectionState: ConnectionState;
  onToggleAllowRemote: () => void;
  onRecheckHost: () => Promise<void>;
  onRefreshTrustedClients: () => Promise<void>;
  onUpdateClientPermission: (
    uuid: string,
    permission: LinkPulsePermission,
    alwaysUseVirtualDisplay: boolean
  ) => Promise<void>;
  onRevokeClient: (uuid: string) => Promise<void>;
  onRemoveTrustedHost: (deviceId: string) => Promise<void>;
  onDisconnectHostSession: (uuid: string | null) => Promise<void>;
  onOpenPermissionSettings: (kind: PermissionKind) => Promise<void>;
  onSaveServerUrl: (url: string) => Promise<void>;
  onRefreshDevices: () => Promise<void>;
  onPairedHost: (record: TrustedHostRecord) => Promise<void>;
  onEnterDesktop: (viewOnly?: boolean) => void;
  onWakeDevice: (device: DeviceInfo) => Promise<void>;
  onOpenLogin: () => void;
  onLogout: () => Promise<void>;
  statusMessage: string;
  diagnosticNotice: DiagnosticNotice | null;
  onDismissDiagnostic: () => void;
  onNotify: (message: string) => void;
}

const QUALITY_ORDER: QualityPreset[] = ["smooth", "balanced", "original"];

export function DesktopDevices({
  devices,
  trustedHosts,
  trustedClients,
  selectedDeviceId,
  onSelectDevice,
  quality,
  onSelectQuality,
  preferVirtualDisplay,
  onToggleVirtualDisplay,
  hostState,
  hostRuntimeStatus,
  effectiveAllowRemote,
  togglingAllowRemote,
  authPolicy,
  user,
  serverUrl,
  connectionState,
  onToggleAllowRemote,
  onRecheckHost,
  onRefreshTrustedClients,
  onUpdateClientPermission,
  onRevokeClient,
  onRemoveTrustedHost,
  onDisconnectHostSession,
  onOpenPermissionSettings,
  onSaveServerUrl,
  onRefreshDevices,
  onPairedHost,
  onEnterDesktop,
  onWakeDevice,
  onOpenLogin,
  onLogout,
  statusMessage,
  diagnosticNotice,
  onDismissDiagnostic,
  onNotify,
}: DesktopDevicesProps) {
  const [groupExpanded, setGroupExpanded] = useState(true);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [pairDialogOpen, setPairDialogOpen] = useState(false);
  const [pairDialogInitialTab, setPairDialogInitialTab] = useState<"share" | "redeem">("share");
  const [pairDialogTargetAddr, setPairDialogTargetAddr] = useState<string | undefined>(undefined);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [displayMetrics, setDisplayMetrics] = useState(() => readLocalDisplayMetrics());

  const idPrefix = useId();
  const virtualDisplayInputId = `${idPrefix}-virtual-display`;
  const virtualDisplayHintId = `${idPrefix}-virtual-display-hint`;

  const userMenuContainerRef = useRef<HTMLDivElement>(null);
  const qualityTabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    const syncMetrics = () => {
      setDisplayMetrics(readLocalDisplayMetrics());
    };
    window.addEventListener("resize", syncMetrics);
    return () => window.removeEventListener("resize", syncMetrics);
  }, []);

  useEffect(() => {
    if (!userMenuOpen) return;
    const handlePointerDown = (event: PointerEvent) => {
      if (
        userMenuContainerRef.current &&
        !userMenuContainerRef.current.contains(event.target as Node)
      ) {
        setUserMenuOpen(false);
      }
    };
    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        setUserMenuOpen(false);
      }
    };
    document.addEventListener("pointerdown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [userMenuOpen]);

  const selectedDevice: DeviceInfo | undefined =
    devices.find((d) => d.device_id === selectedDeviceId) ?? devices[0];
  const isOnline = selectedDevice?.status === "online";
  const qualityIndex = QUALITY_META[quality].index;
  const userName = user?.display_name || user?.account || "";

  const isControllerOnlyHost =
    hostRuntimeStatus?.support_level === "controller_only_fallback" ||
    hostRuntimeStatus?.support_level === "unsupported" ||
    hostRuntimeStatus?.degradation === "unsupported_hardware_or_os";

  const hostHasMissingPermissions = Boolean(
    hostRuntimeStatus && hostRuntimeStatus.missing_permissions.length > 0
  );

  const supportsVirtualDisplay = deviceSupportsVirtualDisplay(selectedDevice);
  const effectiveVirtualDisplay = supportsVirtualDisplay && preferVirtualDisplay;

  const negotiated = useMemo(
    () => negotiateStreamConfig(quality, selectedDevice, displayMetrics),
    [quality, selectedDevice, displayMetrics]
  );

  const virtualDisplayHint = useMemo(() => {
    if (!selectedDevice) return "";
    if (supportsVirtualDisplay) {
      return effectiveVirtualDisplay
        ? "已开启 Windows SudoVDA 独立虚拟屏，将按协商分辨率输出"
        : "默认直采物理显示器，可按需开启 Windows SudoVDA 虚拟屏";
    }
    if (selectedDevice.os !== "windows") {
      return `当前目标为 ${selectedDevice.os_version}，虚拟屏仅支持 Windows 主机，将使用物理显示器`;
    }
    return "目标 Windows 未启用 SudoVDA 虚拟屏驱动，将使用物理显示器";
  }, [selectedDevice, supportsVirtualDisplay, effectiveVirtualDisplay]);

  const discoveryStatusLabel =
    user && connectionState === "connected"
      ? "同账号直连 · 免配对就绪"
      : user && (connectionState === "connecting" || connectionState === "reconnecting")
        ? "正在同步账号设备…"
        : "局域网直连 · 免配对就绪";

  const openPairDialog = (tab: "share" | "redeem", targetAddr?: string) => {
    setPairDialogInitialTab(tab);
    setPairDialogTargetAddr(targetAddr);
    setPairDialogOpen(true);
  };

  const handleRefreshClick = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onRefreshDevices();
    } finally {
      setRefreshing(false);
    }
  };

  const handleQualityTabKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const currentIdx = QUALITY_ORDER.indexOf(quality);
    if (currentIdx === -1) return;
    let nextIdx: number | null = null;
    if (event.key === "ArrowRight") {
      nextIdx = (currentIdx + 1) % QUALITY_ORDER.length;
    } else if (event.key === "ArrowLeft") {
      nextIdx = (currentIdx - 1 + QUALITY_ORDER.length) % QUALITY_ORDER.length;
    } else if (event.key === "Home") {
      nextIdx = 0;
    } else if (event.key === "End") {
      nextIdx = QUALITY_ORDER.length - 1;
    }
    if (nextIdx !== null) {
      event.preventDefault();
      onSelectQuality(QUALITY_ORDER[nextIdx]);
      qualityTabRefs.current[nextIdx]?.focus();
    }
  };

  const handleVirtualDisplayChange = (event: ChangeEvent<HTMLInputElement>) => {
    if (!supportsVirtualDisplay) {
      onNotify(virtualDisplayHint);
      return;
    }
    onToggleVirtualDisplay(event.target.checked);
  };

  const renderDeviceRow = (device: DeviceInfo) => {
    const active = device.device_id === selectedDevice?.device_id;
    const deviceOnline = device.status === "online";
    return (
      <li key={device.device_id} className="relative">
        {active && (
          <motion.div
            layoutId="sidebar-active-pill"
            transition={{ duration: 0.24, ease: [0.32, 0.72, 0, 1] }}
            className="absolute inset-0 rounded bg-surface-container-high pointer-events-none"
            aria-hidden="true"
          />
        )}
        <button
          type="button"
          aria-current={active ? "page" : undefined}
          onClick={() => onSelectDevice(device.device_id)}
          className={`relative z-10 w-full h-8 flex items-center justify-between px-2.5 rounded transition-colors duration-state-change ease-state-change ${
            deviceOnline ? "text-on-surface" : "text-on-surface-variant"
          } ${
            active
              ? ""
              : deviceOnline
                ? "hover:bg-surface-container-high/50"
                : "hover:bg-surface-container-high/40"
          }`}
        >
          <span className="flex items-center gap-2 min-w-0">
            <DeviceOsIcon os={device.os} active={active} offline={!deviceOnline} />
            <span
              className={`truncate ${
                active ? "font-label text-label-md" : "font-body text-body-sm"
              } ${deviceOnline ? "" : "text-on-surface-variant"}`}
            >
              {device.name}
            </span>
          </span>
          <span className="flex items-center gap-1.5 shrink-0">
            {device.is_self && (
              <span className="px-1 py-0.2 rounded bg-surface-container-low text-on-surface-variant font-label text-[10px]">
                本机
              </span>
            )}
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                deviceOnline ? "bg-tertiary online-pulse" : "bg-outline"
              }`}
              title={deviceOnline ? "在线" : "离线"}
              aria-label={deviceOnline ? "在线" : "离线"}
            />
          </span>
        </button>
      </li>
    );
  };

  return (
    <div className="min-h-screen w-full flex bg-surface">
      {/* Left Sidebar (~232px) */}
      <aside className="w-[232px] shrink-0 min-h-screen bg-background border-r border-outline-variant flex flex-col justify-between select-none">
        <div className="flex flex-col min-h-0 overflow-y-auto">
          {/* macOS Traffic Lights + Brand */}
          <div
            data-tauri-drag-region
            className="px-4 pt-4 pb-3 flex items-center justify-between"
          >
            <TrafficLights />
            <BrandMark />
          </div>

          {/* Unified Device List Section */}
          <div className="px-2.5 pt-2">
            <div className="flex items-center gap-1">
              <button
                type="button"
                aria-expanded={groupExpanded}
                aria-controls="my-device-list"
                onClick={() => setGroupExpanded((prev) => !prev)}
                className="flex-1 flex items-center justify-between px-2 py-1.5 rounded text-on-surface-variant hover:text-on-surface transition-colors duration-state-change ease-state-change"
              >
                <span className="flex items-center gap-1">
                  <span
                    className="material-symbols-outlined text-[15px] transition-transform duration-state-change ease-state-change"
                    style={{ transform: groupExpanded ? "rotate(0deg)" : "rotate(-90deg)" }}
                    aria-hidden="true"
                  >
                    expand_more
                  </span>
                  <span className="font-label text-label-sm">我的设备</span>
                </span>
                <span className="font-mono text-[11px] text-outline tabular-nums">
                  {devices.length}
                </span>
              </button>

              <button
                type="button"
                aria-label="添加设备 / 信任码"
                title="通过 IP、二维码或 6 位信任码添加设备"
                onClick={() => openPairDialog("redeem")}
                className="inline-flex items-center justify-center min-w-[26px] min-h-[26px] rounded text-on-surface-variant hover:bg-surface-container-high/70 hover:text-on-surface transition-colors duration-state-change ease-state-change"
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  add
                </span>
              </button>
            </div>

            <AnimatePresence initial={false}>
              {groupExpanded && (
                <motion.nav
                  id="my-device-list"
                  aria-label="我的设备"
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  transition={{ duration: 0.22, ease: [0.32, 0.72, 0, 1] }}
                  className="mt-0.5 overflow-hidden"
                >
                  {devices.length > 0 ? (
                    <ul className="flex flex-col gap-0.5">
                      {devices.map((dev) => renderDeviceRow(dev))}
                    </ul>
                  ) : (
                    <p className="px-2.5 py-2 font-body text-body-sm text-on-surface-variant">
                      正在发现同账号及局域网设备…
                    </p>
                  )}
                </motion.nav>
              )}
            </AnimatePresence>
          </div>
        </div>

        {/* Bottom Sidebar Controls */}
        <div
          ref={userMenuContainerRef}
          className="border-t border-outline-variant p-2.5 flex flex-col gap-1 relative"
        >
          {/* 允许本机被远程 */}
          <div className="flex items-center justify-between gap-2 px-2.5 py-2 rounded bg-surface border border-outline-variant">
            <div className="flex flex-col min-w-0">
              <span id="host-toggle-label" className="font-label text-label-sm text-on-surface">
                允许本机被远程
              </span>
              <span
                id="host-ip"
                className="font-mono text-mono-xs text-on-surface-variant tabular-nums truncate"
              >
                {isControllerOnlyHost
                  ? "仅主控模式"
                  : hostHasMissingPermissions && effectiveAllowRemote
                    ? `${hostState.local_ip} · 待授权`
                    : hostState.local_ip}
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={effectiveAllowRemote}
              aria-labelledby="host-toggle-label"
              aria-describedby="host-ip"
              aria-busy={togglingAllowRemote}
              disabled={togglingAllowRemote}
              onClick={onToggleAllowRemote}
              className={`relative inline-flex h-5 w-9 shrink-0 rounded-full p-0.5 transition-colors duration-spring-switch ease-spring-switch disabled:opacity-60 ${
                isControllerOnlyHost ? "cursor-not-allowed" : "cursor-pointer"
              } ${effectiveAllowRemote ? "bg-primary" : "bg-surface-container-high"}`}
            >
              <span
                className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-surface shadow-sm transition-transform duration-spring-switch ease-spring-switch ${
                  effectiveAllowRemote ? "translate-x-4" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          {/* 设置 */}
          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            className="w-full flex items-center justify-between px-2.5 py-1.5 rounded text-on-surface-variant hover:bg-surface-container-high/60 hover:text-on-surface transition-colors duration-state-change ease-state-change"
          >
            <span className="flex items-center gap-2.5">
              <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                settings
              </span>
              <span className="font-body text-body-sm">偏好设置</span>
            </span>
            {hostHasMissingPermissions && (
              <span
                className="w-2 h-2 rounded-full bg-error shrink-0"
                title="需要系统权限确认"
                aria-label="需要系统权限确认"
              />
            )}
          </button>

          {/* Optional Account Entry (Signed-in User Popover OR Quiet Optional Sign-in Button) */}
          {user ? (
            <>
              <AnimatePresence>
                {userMenuOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 4 }}
                    transition={{ duration: 0.18, ease: [0.32, 0.72, 0, 1] }}
                    role="menu"
                    aria-label="账号菜单"
                    className="absolute bottom-[46px] left-2.5 right-2.5 z-30 rounded-md border border-outline-variant bg-surface shadow-md p-1 flex flex-col gap-0.5"
                  >
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setUserMenuOpen(false);
                        setSettingsOpen(true);
                      }}
                      className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded text-left font-body text-body-sm text-on-surface hover:bg-surface-container-low transition-colors duration-state-change"
                    >
                      <span
                        className="material-symbols-outlined text-[16px] text-on-surface-variant"
                        aria-hidden="true"
                      >
                        tune
                      </span>
                      <span>偏好设置</span>
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setUserMenuOpen(false);
                        void onLogout();
                      }}
                      className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded text-left font-body text-body-sm text-error hover:bg-error-container/60 transition-colors duration-state-change"
                    >
                      <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                        logout
                      </span>
                      <span>退出登录</span>
                    </button>
                  </motion.div>
                )}
              </AnimatePresence>

              <button
                type="button"
                aria-haspopup="menu"
                aria-expanded={userMenuOpen}
                onClick={() => setUserMenuOpen((prev) => !prev)}
                className="w-full flex items-center justify-between px-2.5 py-1.5 rounded hover:bg-surface-container-high/60 transition-colors duration-state-change ease-state-change"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <img
                    src={userAvatar}
                    alt={userName}
                    className="w-6 h-6 rounded-full object-cover border border-outline-variant shrink-0"
                  />
                  <span className="font-label text-label-sm text-on-surface truncate">
                    {userName}
                  </span>
                </span>
                <span
                  className="material-symbols-outlined text-[15px] text-on-surface-variant"
                  aria-hidden="true"
                >
                  unfold_more
                </span>
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onOpenLogin}
              className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded text-on-surface-variant hover:bg-surface-container-high/60 hover:text-on-surface transition-colors duration-state-change ease-state-change"
            >
              <span className="flex items-center gap-2 min-w-0">
                <span
                  className="material-symbols-outlined text-[16px] text-primary"
                  aria-hidden="true"
                >
                  cloud_sync
                </span>
                <span className="flex flex-col items-start min-w-0">
                  <span className="font-label text-label-sm text-on-surface truncate">
                    登录瞬连账号
                  </span>
                  <span className="font-body text-[11px] text-on-surface-variant truncate">
                    跨网同步 · 可选
                  </span>
                </span>
              </span>
              <span className="material-symbols-outlined text-[15px] shrink-0" aria-hidden="true">
                chevron_right
              </span>
            </button>
          )}
        </div>
      </aside>

      {/* Right Main Detail Area */}
      <main className="flex-1 min-w-0 min-h-screen bg-surface flex flex-col">
        {/* Header Row */}
        <header
          data-tauri-drag-region
          className="px-4 md:px-6 py-3 border-b border-outline-variant flex flex-wrap items-center justify-between gap-2 shrink-0 select-none"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-inverse-surface text-on-primary shrink-0">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isOnline ? "bg-tertiary online-pulse" : "bg-outline"
                }`}
              />
              <span className="font-label text-label-sm">
                {selectedDevice ? (isOnline ? "在线" : "离线") : "局域网就绪"}
              </span>
            </span>
            <h1 className="font-headline text-headline-md text-on-surface truncate">
              {selectedDevice ? selectedDevice.name : "我的设备"}
            </h1>
            {selectedDevice?.is_self && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-label text-label-sm shrink-0 bg-surface-container-low text-on-surface-variant">
                <span className="material-symbols-outlined text-[14px]" aria-hidden="true">
                  laptop_mac
                </span>
                <span>本机</span>
              </span>
            )}
            {selectedDevice && (
              <button
                type="button"
                aria-label="查看设备地址详情"
                onClick={() => {
                  const candidate = selectedDevice.candidates[0]?.addr ?? "未知";
                  const mac = selectedDevice.mac_address
                    ? ` · MAC ${selectedDevice.mac_address}`
                    : "";
                  onNotify(`${selectedDevice.name} · 候选地址 ${candidate}${mac}`);
                }}
                className="inline-flex items-center justify-center min-w-[28px] min-h-[28px] rounded text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface transition-colors duration-state-change ease-state-change"
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  more_horiz
                </span>
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {statusMessage && (
              <span
                role="status"
                aria-live="polite"
                className="max-w-[260px] truncate px-2.5 py-1 rounded-full bg-secondary text-on-secondary font-label text-label-sm"
              >
                {statusMessage}
              </span>
            )}
            <button
              type="button"
              onClick={() => openPairDialog(isControllerOnlyHost ? "redeem" : "share")}
              className="inline-flex items-center gap-1.5 min-h-[32px] px-2.5 rounded border border-outline-variant bg-surface text-on-surface hover:bg-surface-container-low font-label text-label-sm transition-colors duration-state-change ease-state-change"
            >
              <span
                className="material-symbols-outlined text-[16px] text-primary"
                aria-hidden="true"
              >
                qr_code_2
              </span>
              <span>添加设备 / 信任码</span>
            </button>
            <button
              type="button"
              aria-label="刷新设备列表"
              aria-busy={refreshing}
              disabled={refreshing}
              title={discoveryStatusLabel}
              onClick={() => void handleRefreshClick()}
              className="inline-flex items-center justify-center min-w-[32px] min-h-[32px] rounded text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface disabled:opacity-50 transition-colors duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                refresh
              </span>
            </button>
          </div>
        </header>

        {/* Detail Content */}
        {selectedDevice ? (
          <div className="flex-1 px-4 md:px-8 py-5 flex flex-col gap-5 w-full min-w-0">
            {diagnosticNotice && (
              <DiagnosticBanner notice={diagnosticNotice} onDismiss={onDismissDiagnostic} />
            )}

            {/* Large Preview + Joined Action Bar */}
            <section className="stagger-1 rounded-md border border-outline-variant overflow-hidden bg-surface">
              {/* Remote Desktop Preview */}
              <button
                type="button"
                onClick={() => {
                  if (isOnline) {
                    onEnterDesktop(false);
                  } else {
                    void onWakeDevice(selectedDevice);
                  }
                }}
                aria-label={
                  isOnline
                    ? `进入 ${selectedDevice.name} 桌面`
                    : `唤醒 ${selectedDevice.name}`
                }
                className="relative block w-full h-[460px] overflow-hidden group cursor-pointer bg-background text-left"
              >
                <img
                  src={win11Wallpaper}
                  alt={`${selectedDevice.name} 远程桌面预览`}
                  className={`w-full h-full object-cover transition-transform duration-surface-enter ease-surface-enter group-hover:scale-[1.03] ${
                    isOnline ? "" : "grayscale opacity-60"
                  }`}
                />

                {/* Quiet centered hover/primary label */}
                <div className="absolute inset-0 bg-inverse-surface/10 group-hover:bg-inverse-surface/25 transition-colors duration-surface-enter ease-surface-enter flex items-center justify-center">
                  <span className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-surface/95 text-on-surface shadow-sm border border-outline-variant transition-transform duration-surface-enter ease-surface-enter group-hover:scale-105">
                    <span className="font-label text-label-md">
                      {isOnline ? "进入桌面" : "局域网唤醒设备"}
                    </span>
                    <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                      {isOnline ? "arrow_forward" : "power_settings_new"}
                    </span>
                  </span>
                </div>
              </button>

              {/* Joined 4-cell Action Bar */}
              <div className="grid grid-cols-2 md:grid-cols-4 divide-x divide-y md:divide-y-0 divide-outline-variant border-t border-outline-variant bg-surface">
                <button
                  type="button"
                  onClick={() => {
                    if (isOnline) {
                      onEnterDesktop(false);
                    } else {
                      void onWakeDevice(selectedDevice);
                    }
                  }}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-primary"
                    aria-hidden="true"
                  >
                    {isOnline ? "desktop_windows" : "power_settings_new"}
                  </span>
                  <span className="font-label text-label-md">
                    {isOnline ? "进入桌面" : "唤醒开机"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (isOnline) {
                      onEnterDesktop(true);
                    } else {
                      onNotify("设备当前离线，无法进入观看模式");
                    }
                  }}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-on-surface-variant"
                    aria-hidden="true"
                  >
                    visibility
                  </span>
                  <span className="font-label text-label-md">观看模式</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (!isOnline) {
                      void onWakeDevice(selectedDevice);
                    } else {
                      onNotify("文件传输通道将在下一阶段随可靠控制流开放");
                    }
                  }}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-on-surface-variant"
                    aria-hidden="true"
                  >
                    {isOnline ? "folder_open" : "power_settings_new"}
                  </span>
                  <span className="font-label text-label-md">
                    {isOnline ? "文件传输" : "唤醒开机"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => setSettingsOpen(true)}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-on-surface-variant"
                    aria-hidden="true"
                  >
                    tune
                  </span>
                  <span className="font-label text-label-md">主机设置</span>
                </button>
              </div>
            </section>

            {/* Quiet 连接信息 Section */}
            <section className="stagger-2 flex flex-col gap-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <h2 className="font-title text-title-sm text-on-surface">连接信息</h2>

                <div className="flex flex-wrap items-center gap-3 shrink-0">
                  {/* 虚拟屏（SudoVDA）Explicit Switch: native HTML switch + role="switch" fallback */}
                  <label
                    htmlFor={virtualDisplayInputId}
                    title={virtualDisplayHint}
                    className={`inline-flex items-center gap-2 min-h-[28px] px-2.5 py-1 rounded border border-outline-variant bg-surface-container-low/60 select-none ${
                      supportsVirtualDisplay ? "cursor-pointer" : "opacity-65 cursor-not-allowed"
                    }`}
                  >
                    <span className="font-label text-label-sm text-on-surface">使用虚拟屏</span>
                    <span
                      aria-hidden="true"
                      className="font-body text-[11px] text-on-surface-variant"
                    >
                      {supportsVirtualDisplay
                        ? effectiveVirtualDisplay
                          ? "SudoVDA"
                          : "物理屏"
                        : "仅物理屏"}
                    </span>
                    <span className="relative inline-flex items-center">
                      <input
                        id={virtualDisplayInputId}
                        type="checkbox"
                        role="switch"
                        {...({ switch: "" } as Record<string, string>)}
                        checked={effectiveVirtualDisplay}
                        aria-disabled={!supportsVirtualDisplay || undefined}
                        aria-describedby={virtualDisplayHintId}
                        onChange={handleVirtualDisplayChange}
                        className="peer sr-only"
                      />
                      <span
                        aria-hidden="true"
                        className={`inline-flex h-5 w-9 shrink-0 rounded-full p-0.5 transition-colors duration-spring-switch ease-spring-switch peer-focus-visible:outline peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-primary ${
                          effectiveVirtualDisplay ? "bg-primary" : "bg-surface-container-high"
                        }`}
                      >
                        <span
                          className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-surface shadow-sm transition-transform duration-spring-switch ease-spring-switch ${
                            effectiveVirtualDisplay ? "translate-x-4" : "translate-x-0"
                          }`}
                        />
                      </span>
                    </span>
                  </label>

                  {/* 画质 Segmented Control */}
                  <div className="flex items-center gap-2">
                    <span className="font-label text-label-sm text-on-surface-variant">画质</span>
                    <div
                      className="relative inline-grid grid-cols-3 p-0.5 rounded bg-surface-container-low border border-outline-variant"
                      role="tablist"
                      aria-label="画质选择"
                      onKeyDown={handleQualityTabKeyDown}
                    >
                      <div
                        className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[48px] rounded-sm bg-surface shadow-sm"
                        style={{ transform: `translateX(${qualityIndex * 48}px)` }}
                        aria-hidden="true"
                      />
                      {QUALITY_ORDER.map((preset, idx) => {
                        const active = quality === preset;
                        return (
                          <button
                            key={preset}
                            ref={(el) => {
                              qualityTabRefs.current[idx] = el;
                            }}
                            type="button"
                            role="tab"
                            aria-selected={active}
                            tabIndex={active ? 0 : -1}
                            onClick={() => onSelectQuality(preset)}
                            className={`relative z-10 w-[48px] py-1 text-center font-label text-label-sm transition-colors duration-state-change ${
                              active ? "text-on-surface" : "text-on-surface-variant"
                            }`}
                          >
                            {QUALITY_META[preset].label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </div>

              <p
                id={virtualDisplayHintId}
                className="font-body text-[12px] text-on-surface-variant leading-relaxed"
              >
                本次协商：
                <span className="font-mono tabular-nums text-on-surface">
                  {negotiated.width}×{negotiated.height} · {negotiated.fps} FPS
                </span>
                {" · "}
                {virtualDisplayHint}
              </p>

              <div className="grid grid-cols-2 md:grid-cols-4 gap-px bg-outline-variant border border-outline-variant rounded overflow-hidden">
                <div className="bg-surface px-4 py-3 flex flex-col gap-1">
                  <span className="font-label text-label-sm text-on-surface-variant">延迟</span>
                  <span className="font-mono text-mono-sm text-on-surface tabular-nums">
                    {selectedDevice.connection_label}
                  </span>
                </div>
                <div className="bg-surface px-4 py-3 flex flex-col gap-1">
                  <span className="font-label text-label-sm text-on-surface-variant">显示</span>
                  <span className="font-mono text-mono-sm text-on-surface tabular-nums">
                    {selectedDevice.display_label}
                  </span>
                </div>
                <div className="bg-surface px-4 py-3 flex flex-col gap-1">
                  <span className="font-label text-label-sm text-on-surface-variant">编码</span>
                  <span className="font-body text-body-sm text-on-surface">
                    {selectedDevice.codec_label}
                  </span>
                </div>
                <div className="bg-surface px-4 py-3 flex flex-col gap-1">
                  <span className="font-label text-label-sm text-on-surface-variant">系统</span>
                  <span className="font-body text-body-sm text-on-surface">
                    {selectedDevice.os_version}
                  </span>
                </div>
              </div>
            </section>
          </div>
        ) : (
          <div className="flex-1 px-6 md:px-8 py-6 flex flex-col gap-6">
            {diagnosticNotice && (
              <DiagnosticBanner notice={diagnosticNotice} onDismiss={onDismissDiagnostic} />
            )}

            <div className="flex-1 flex flex-col items-center justify-center gap-3 text-center">
              <div className="w-12 h-12 rounded-md bg-secondary text-primary flex items-center justify-center">
                <span className="material-symbols-outlined text-[28px]" aria-hidden="true">
                  wifi_tethering
                </span>
              </div>
              <p className="font-title text-title-md text-on-surface">{discoveryStatusLabel}</p>
              <p className="font-body text-body-sm text-on-surface-variant max-w-md">
                登录同一瞬连账号或在同一局域网内运行瞬连，设备会自动出现在左侧列表；若跨子网或 mDNS 不可用，可直接通过局域网 IP 与 6 位信任码手动添加。
              </p>
              <div className="mt-2 flex flex-wrap items-center justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => openPairDialog("redeem")}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
                >
                  <span className="material-symbols-outlined text-[17px]" aria-hidden="true">
                    qr_code_2
                  </span>
                  <span>添加设备 / 信任码</span>
                </button>
                {!user && (
                  <button
                    type="button"
                    onClick={onOpenLogin}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded border border-outline-variant bg-surface text-on-surface font-label text-label-md hover:bg-surface-container-low transition-colors duration-state-change"
                  >
                    <span className="material-symbols-outlined text-[17px]" aria-hidden="true">
                      cloud_sync
                    </span>
                    <span>登录瞬连账号</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleRefreshClick()}
                  className="px-4 py-2 rounded border border-outline-variant bg-surface text-on-surface font-label text-label-md hover:bg-surface-container-low transition-colors duration-state-change"
                >
                  刷新发现
                </button>
              </div>
            </div>
          </div>
        )}
      </main>

      <LanPairAddDialog
        open={pairDialogOpen}
        hostState={hostState}
        hostRuntimeStatus={hostRuntimeStatus}
        effectiveAllowRemote={effectiveAllowRemote}
        togglingAllowRemote={togglingAllowRemote}
        initialTab={pairDialogInitialTab}
        initialTargetAddr={pairDialogTargetAddr}
        onToggleAllowRemote={onToggleAllowRemote}
        onPairedHost={onPairedHost}
        onClose={() => {
          setPairDialogOpen(false);
          setPairDialogTargetAddr(undefined);
        }}
      />

      <SettingsDialog
        open={settingsOpen}
        hostState={hostState}
        hostRuntimeStatus={hostRuntimeStatus}
        effectiveAllowRemote={effectiveAllowRemote}
        togglingAllowRemote={togglingAllowRemote}
        trustedClients={trustedClients}
        trustedHosts={trustedHosts}
        authPolicy={authPolicy}
        serverUrl={serverUrl}
        onToggleAllowRemote={onToggleAllowRemote}
        onRecheckHost={onRecheckHost}
        onRefreshTrustedClients={onRefreshTrustedClients}
        onUpdateClientPermission={onUpdateClientPermission}
        onRevokeClient={onRevokeClient}
        onRemoveTrustedHost={onRemoveTrustedHost}
        onDisconnectHostSession={onDisconnectHostSession}
        onOpenPermissionSettings={onOpenPermissionSettings}
        onSaveServerUrl={onSaveServerUrl}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}
