import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import userAvatar from "../assets/user_avatar.jpg";
import win11Wallpaper from "../assets/win11_bloom_wallpaper.jpg";
import {
  QUALITY_META,
  type ConnectionState,
  type DeviceInfo,
  type LocalHostState,
  type QualityPreset,
  type UserProfile,
  type WinHostStatus,
} from "../types";
import { BrandMark, DeviceOsIcon } from "./BrandMark";
import { SettingsDialog } from "./SettingsDialog";
import { TrafficLights } from "./TrafficLights";

interface DesktopDevicesProps {
  devices: DeviceInfo[];
  selectedDeviceId: string;
  onSelectDevice: (deviceId: string) => void;
  quality: QualityPreset;
  onSelectQuality: (quality: QualityPreset) => void;
  hostState: LocalHostState;
  winHostStatus: WinHostStatus | null;
  user: UserProfile | null;
  serverUrl: string;
  connectionState: ConnectionState;
  onToggleAllowRemote: () => void;
  onRecheckWinHost: () => Promise<void>;
  onSaveApolloCredentials: (username: string, password: string) => Promise<void>;
  onSaveServerUrl: (url: string) => Promise<void>;
  onRefreshDevices: () => Promise<void>;
  onEnterDesktop: (viewOnly?: boolean) => void;
  onWakeDevice: (device: DeviceInfo) => Promise<void>;
  onLogout: () => Promise<void>;
  statusMessage: string;
  onNotify: (message: string) => void;
}

const QUALITY_ORDER: QualityPreset[] = ["smooth", "balanced", "original"];

export function DesktopDevices({
  devices,
  selectedDeviceId,
  onSelectDevice,
  quality,
  onSelectQuality,
  hostState,
  winHostStatus,
  user,
  serverUrl,
  connectionState,
  onToggleAllowRemote,
  onRecheckWinHost,
  onSaveApolloCredentials,
  onSaveServerUrl,
  onRefreshDevices,
  onEnterDesktop,
  onWakeDevice,
  onLogout,
  statusMessage,
  onNotify,
}: DesktopDevicesProps) {
  const [groupExpanded, setGroupExpanded] = useState(true);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);

  const selectedIndex = Math.max(
    0,
    devices.findIndex((d) => d.device_id === selectedDeviceId)
  );
  const selectedDevice: DeviceInfo | undefined = devices[selectedIndex] ?? devices[0];
  const isOnline = selectedDevice?.status === "online";
  const qualityIndex = QUALITY_META[quality].index;
  const userName = user?.display_name || "陈默";

  const connectionLabel =
    connectionState === "connected"
      ? "控制面已实时连接"
      : connectionState === "reconnecting"
        ? "正在重连控制服务器…"
        : connectionState === "connecting"
          ? "正在连接控制服务器…"
          : "控制面未连接";

  return (
    <div className="min-h-screen w-full flex bg-surface">
      {/* Left Sidebar (~220px) */}
      <aside className="w-[220px] shrink-0 min-h-screen bg-background border-r border-outline-variant flex flex-col justify-between select-none">
        <div className="flex flex-col">
          {/* macOS Traffic Lights + Brand */}
          <div
            data-tauri-drag-region
            className="px-4 pt-4 pb-3 flex items-center justify-between"
          >
            <TrafficLights />
            <BrandMark />
          </div>

          {/* Collapsible Group: 我的设备 */}
          <div className="px-2.5 pt-2">
            <button
              type="button"
              aria-expanded={groupExpanded}
              aria-controls="device-list-wrap"
              onClick={() => setGroupExpanded((prev) => !prev)}
              className="w-full flex items-center justify-between px-2 py-1.5 rounded text-on-surface-variant hover:text-on-surface transition-colors duration-state-change ease-state-change"
            >
              <span className="font-label text-label-sm">我的设备</span>
              <span
                className="material-symbols-outlined text-[16px] transition-transform duration-state-change ease-state-change"
                style={{ transform: groupExpanded ? "rotate(0deg)" : "rotate(-90deg)" }}
                aria-hidden="true"
              >
                expand_more
              </span>
            </button>

            <AnimatePresence initial={false}>
              {groupExpanded && (
                <motion.nav
                  id="device-list-wrap"
                  aria-label="我的设备"
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  transition={{ duration: 0.22, ease: [0.32, 0.72, 0, 1] }}
                  className="relative mt-1 overflow-hidden"
                >
                  {devices.length > 0 && selectedDevice && (
                    <div
                      className="sidebar-highlight absolute left-0 right-0 top-0 h-8 rounded bg-surface-container-high pointer-events-none"
                      style={{ transform: `translateY(${selectedIndex * 34}px)` }}
                      aria-hidden="true"
                    />
                  )}

                  {devices.length > 0 ? (
                    <ul className="relative flex flex-col gap-0.5">
                      {devices.map((device) => {
                        const active = device.device_id === selectedDevice?.device_id;
                        const deviceOnline = device.status === "online";
                        return (
                          <li key={device.device_id}>
                            <button
                              type="button"
                              aria-current={active ? "page" : undefined}
                              onClick={() => onSelectDevice(device.device_id)}
                              className={`w-full h-8 flex items-center justify-between px-2.5 rounded transition-colors duration-state-change ease-state-change ${
                                deviceOnline
                                  ? "text-on-surface"
                                  : "text-on-surface-variant"
                              } ${
                                active
                                  ? ""
                                  : deviceOnline
                                    ? "hover:bg-surface-container-high/50"
                                    : "hover:bg-surface-container-high/40"
                              }`}
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <DeviceOsIcon
                                  os={device.os}
                                  active={active}
                                  offline={!deviceOnline}
                                />
                                <span
                                  className={`truncate ${
                                    active
                                      ? "font-label text-label-md"
                                      : "font-body text-body-sm"
                                  } ${deviceOnline ? "" : "text-on-surface-variant"}`}
                                >
                                  {device.name}
                                </span>
                              </span>
                              <span
                                className={`w-2 h-2 rounded-full shrink-0 ${
                                  deviceOnline ? "bg-tertiary online-pulse" : "bg-outline"
                                }`}
                                title={deviceOnline ? "在线" : "离线"}
                                aria-label={deviceOnline ? "在线" : "离线"}
                              />
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <p className="px-2.5 py-3 font-body text-body-sm text-on-surface-variant">
                      {connectionState === "connecting" || connectionState === "reconnecting"
                        ? "正在同步账号设备…"
                        : "暂无已注册设备"}
                    </p>
                  )}
                </motion.nav>
              )}
            </AnimatePresence>
          </div>
        </div>

        {/* Bottom Sidebar Controls */}
        <div className="border-t border-outline-variant p-2.5 flex flex-col gap-1 relative">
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
                {hostState.local_ip}
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={hostState.allow_remote}
              aria-labelledby="host-toggle-label"
              aria-describedby="host-ip"
              onClick={onToggleAllowRemote}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors duration-spring-switch ease-spring-switch ${
                hostState.allow_remote ? "bg-primary" : "bg-surface-container-high"
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-surface shadow-sm transition-transform duration-spring-switch ease-spring-switch ${
                  hostState.allow_remote ? "translate-x-4" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          {/* 设置 */}
          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded text-on-surface-variant hover:bg-surface-container-high/60 hover:text-on-surface transition-colors duration-state-change ease-state-change"
          >
            <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
              settings
            </span>
            <span className="font-body text-body-sm">设置</span>
          </button>

          {/* User Account Popover Menu */}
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

          {/* 用户 */}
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
        </div>
      </aside>

      {/* Right Main Detail Area */}
      <main className="flex-1 min-w-0 min-h-screen bg-surface flex flex-col">
        {/* Header Row */}
        <header
          data-tauri-drag-region
          className="px-4 md:px-6 py-3 border-b border-outline-variant flex flex-wrap items-center justify-between gap-2 shrink-0 select-none"
        >
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-inverse-surface text-on-primary">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isOnline ? "bg-tertiary online-pulse" : "bg-outline"
                }`}
              />
              <span className="font-label text-label-sm">
                {selectedDevice ? (isOnline ? "在线" : "离线") : "待同步"}
              </span>
            </span>
            <h1 className="font-headline text-headline-md text-on-surface">
              {selectedDevice ? selectedDevice.name : "我的设备"}
            </h1>
            {selectedDevice && (
              <button
                type="button"
                aria-label="设备更多选项"
                onClick={() => {
                  const candidate = selectedDevice.candidates[0]?.addr ?? "未知";
                  const mac = selectedDevice.mac_address
                    ? ` · MAC ${selectedDevice.mac_address}`
                    : "";
                  onNotify(`${selectedDevice.name} · 候选地址 ${candidate}${mac}`);
                }}
                className="inline-flex items-center justify-center w-7 h-7 rounded text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface transition-colors duration-state-change ease-state-change"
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
                className="px-2.5 py-1 rounded-full bg-secondary text-on-secondary font-label text-label-sm"
              >
                {statusMessage}
              </span>
            )}
            <button
              type="button"
              aria-label="刷新设备列表"
              title={connectionLabel}
              onClick={() => void onRefreshDevices()}
              className="inline-flex items-center justify-center w-8 h-8 rounded text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface transition-colors duration-state-change ease-state-change"
            >
              <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                notifications
              </span>
            </button>
            <button
              type="button"
              aria-label="账号菜单"
              onClick={() => void onLogout()}
              className="rounded-full focus-visible:outline-primary"
            >
              <img
                src={userAvatar}
                alt="用户头像"
                className="w-7 h-7 rounded-full object-cover border border-outline-variant"
              />
            </button>
          </div>
        </header>

        {/* Detail Content */}
        {selectedDevice ? (
          <div className="flex-1 px-4 md:px-8 py-5 flex flex-col gap-5 w-full min-w-0">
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
                className="relative block w-full h-[480px] overflow-hidden group cursor-pointer bg-background text-left"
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
                      {isOnline ? "进入桌面" : "唤醒设备"}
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
                  onClick={() => onNotify("文件传输通道将在 Phase 2 随可靠控制流上线")}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-on-surface-variant"
                    aria-hidden="true"
                  >
                    folder_open
                  </span>
                  <span className="font-label text-label-md">文件传输</span>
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
                  onClick={() => onNotify("远程终端将在 Phase 2 控制通道就绪后开放")}
                  className="flex items-center justify-center gap-2 py-3 px-3 text-on-surface hover:bg-surface-container-low transition-colors duration-state-change ease-state-change"
                >
                  <span
                    className="material-symbols-outlined text-[18px] text-on-surface-variant"
                    aria-hidden="true"
                  >
                    terminal
                  </span>
                  <span className="font-label text-label-md">终端</span>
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
                    more_horiz
                  </span>
                  <span className="font-label text-label-md">更多</span>
                </button>
              </div>
            </section>

            {/* Quiet 连接信息 Section */}
            <section className="stagger-2 flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-title text-title-sm text-on-surface">连接信息</h2>

                {/* 画质 Segmented Control */}
                <div className="flex items-center gap-2">
                  <span className="font-label text-label-sm text-on-surface-variant">画质</span>
                  <div
                    className="relative inline-grid grid-cols-3 p-0.5 rounded bg-surface-container-low border border-outline-variant"
                    role="tablist"
                    aria-label="画质选择"
                  >
                    <div
                      className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[48px] rounded-sm bg-surface shadow-sm"
                      style={{ transform: `translateX(${qualityIndex * 48}px)` }}
                      aria-hidden="true"
                    />
                    {QUALITY_ORDER.map((preset) => {
                      const active = quality === preset;
                      return (
                        <button
                          key={preset}
                          type="button"
                          role="tab"
                          aria-selected={active}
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
          <div className="flex-1 px-8 py-12 flex flex-col items-center justify-center gap-3 text-center">
            <span
              className="material-symbols-outlined text-[40px] text-on-surface-variant/60"
              aria-hidden="true"
            >
              devices
            </span>
            <p className="font-title text-title-sm text-on-surface">{connectionLabel}</p>
            <p className="font-body text-body-sm text-on-surface-variant max-w-sm">
              在另一台电脑或手机上登录同一账号，即可在局域网自动发现并一键直连。
            </p>
            <button
              type="button"
              onClick={() => void onRefreshDevices()}
              className="mt-1 px-4 py-1.5 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
            >
              刷新设备
            </button>
          </div>
        )}
      </main>

      <SettingsDialog
        open={settingsOpen}
        hostState={hostState}
        winHostStatus={winHostStatus}
        serverUrl={serverUrl}
        onToggleAllowRemote={onToggleAllowRemote}
        onRecheckWinHost={onRecheckWinHost}
        onSaveApolloCredentials={onSaveApolloCredentials}
        onSaveServerUrl={onSaveServerUrl}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}
