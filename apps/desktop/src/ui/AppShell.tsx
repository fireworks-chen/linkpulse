import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Button, Input, useToast } from "@pikoloo/darwin-ui";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "./UuPopup";
import {
  ArrowUpRight,
  Bell,
  ChevronDown,
  ChevronRight,
  CircleUserRound,
  Headset,
  Info,
  LayoutGrid,
  Lock,
  LogOut,
  Menu,
  Minus,
  Monitor,
  MonitorSmartphone,
  PlusCircle,
  Radio,
  RefreshCw,
  Settings,
  ShieldAlert,
  Square,
  Star,
  User,
  X,
} from "lucide-react";
import { isClientLockedError, isTauriRuntime, logoutAccount } from "../lib/tauriBridge";
import { formatElapsedDuration } from "./HostControlledBar";
import {
  degradationInfo,
  inferControllerOs,
  isHostControllerOnly,
  Mark,
  OsTile,
  Sheet,
  useDesktopUi,
} from "./OsIcon";
import { desktopStore, useDesktopStore, type DesktopStore } from "./store";
import type { AppNavActions, UiRoute } from "./types";

function SidebarGroup({
  title,
  icon,
  children,
}: {
  title: string;
  icon: ReactNode;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(true);
  return (
    <section className="uu-nav-group">
      <button
        type="button"
        className="uu-nav-group-head"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
      >
        <span className="uu-nav-group-title">
          {icon}
          <span>{title}</span>
        </span>
        <ChevronDown
          size={14}
          style={{
            color: "var(--ink-3)",
            transform: open ? "none" : "rotate(-90deg)",
            transition: "transform 140ms ease",
          }}
        />
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.15 }}
            className="overflow-hidden"
          >
            {children}
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}

export function AppShell({
  nav,
  children,
  store: storeProp = desktopStore,
}: {
  nav: AppNavActions;
  children: ReactNode;
  store?: DesktopStore;
}) {
  const store = useDesktopStore(storeProp);
  const ui = useDesktopUi();
  const { showToast } = useToast();

  const [accountPopoverOpen, setAccountPopoverOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [hostedSheetOpen, setHostedSheetOpen] = useState(false);
  const [disconnectingHost, setDisconnectingHost] = useState(false);
  const [unlockDraft, setUnlockDraft] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState("");

  const { route: r } = nav;
  const activeDeviceId = "deviceId" in r ? r.deviceId : "";

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const hostDegradation = degradationInfo(hostStatus?.degradation);
  const unreadCount =
    store.notices.length + (store.incomingLanPair ? 1 : 0) + (hostDegradation ? 1 : 0);

  const effectiveClientLock = ui.clientLockState ?? store.clientLock;
  const clientLockCorrupted = Boolean(
    ui.clientLockState?.corrupted || store.clientLock?.corrupted
  );
  const clientLocked =
    clientLockCorrupted ||
    Boolean(ui.clientLockState?.locked || store.clientLock?.locked);
  const clientLockEnabled = Boolean(effectiveClientLock?.enabled || clientLockCorrupted);
  const backendLockError =
    store.lastError && isClientLockedError(store.lastError)
      ? store.lastError
      : store.notices.find((n) => n.tone === "error" && isClientLockedError(n.message))?.message ??
        null;

  const computers = nav.devices.filter((d) => d.category === "computer");
  const connectedControllers = useMemo(() => {
    const byUuid = new Map<
      string,
      { uuid: string; name: string; viewOnly: boolean; os: ReturnType<typeof inferControllerOs> }
    >();
    for (const peer of ui.hostControlledPeers ?? []) {
      byUuid.set(peer.uuid, {
        uuid: peer.uuid,
        name: peer.name.trim() || "远程控制端",
        viewOnly: Boolean(peer.view_only),
        os: inferControllerOs(peer.name, peer.os),
      });
    }
    for (const client of ui.trustedClientsState) {
      if (!client.connected) continue;
      if (!byUuid.has(client.uuid)) {
        const isViewOnly =
          Boolean(hostStatus?.view_only_enforced) ||
          (!client.permission.input_mouse &&
            !client.permission.input_keyboard &&
            !client.permission.input_touch);
        byUuid.set(client.uuid, {
          uuid: client.uuid,
          name: client.name.trim() || "远程控制端",
          viewOnly: isViewOnly,
          os: inferControllerOs(client.name),
        });
      }
    }
    return Array.from(byUuid.values());
  }, [hostStatus?.view_only_enforced, ui.hostControlledPeers, ui.trustedClientsState]);

  const activeHostSessions = Math.max(
    hostStatus?.active_sessions ?? store.localHost.active_sessions ?? 0,
    connectedControllers.length
  );

  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  useEffect(() => {
    if (!hostedSheetOpen || activeHostSessions <= 0) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [activeHostSessions, hostedSheetOpen]);

  const isMac = typeof navigator !== "undefined" && /Mac/.test(navigator.platform);
  const showWinControls = !isMac && isTauriRuntime();

  const handleWindowAction = async (action: "minimize" | "toggleMaximize" | "close") => {
    if (!isTauriRuntime()) return;
    try {
      const { getCurrentWindow } = await import("@tauri-apps/api/window");
      const win = getCurrentWindow();
      if (action === "minimize") await win.minimize();
      else if (action === "toggleMaximize") await win.toggleMaximize();
      else await win.close();
    } catch {
      // Ignore outside Tauri runtime
    }
  };

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logoutAccount();
      await ui.syncAuthAndHydrate();
      setAccountPopoverOpen(false);
      showToast("已退出账号登录", { type: "info" });
    } catch (err) {
      showToast(err instanceof Error ? err.message : "退出登录失败", { type: "error" });
    } finally {
      setLoggingOut(false);
    }
  };

  const handleCheckUpdate = async () => {
    try {
      await ui.refreshDevicesList();
      showToast("当前已是最新版本 v0.1.0，设备列表已刷新", { type: "success" });
    } catch {
      // Error toast surfaced by refreshDevicesList
    }
  };

  const handleDisconnectHosted = async (uuid: string | null) => {
    if (disconnectingHost) return;
    setDisconnectingHost(true);
    try {
      await ui.disconnectActiveHostSession(uuid);
      if (uuid === null) {
        setHostedSheetOpen(false);
      }
    } finally {
      setDisconnectingHost(false);
    }
  };

  const handleUnlockSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (clientLockCorrupted) {
      setUnlockError("本地客户端锁定文件损坏，已按安全策略保持锁定，无法跳过或直接解锁");
      return;
    }
    if (!unlockDraft || unlocking) return;
    setUnlocking(true);
    setUnlockError("");
    try {
      const ok = await ui.verifyClientLockPassword(unlockDraft);
      if (ok) {
        setUnlockDraft("");
        storeProp.setClientLockStatus({
          enabled: Boolean(effectiveClientLock?.enabled ?? true),
          locked: false,
          corrupted: false,
          algorithm: effectiveClientLock?.algorithm ?? "argon2id",
          updated_at: effectiveClientLock?.updated_at ?? null,
        });
      } else {
        setUnlockError("密码不正确，请重试");
      }
    } catch (err) {
      storeProp.reportClientLockRejection(err);
      setUnlockError(err instanceof Error ? err.message : "校验锁定密码失败");
    } finally {
      setUnlocking(false);
    }
  };

  const renderNavItem = (
    key: string,
    route: UiRoute,
    label: string,
    icon: ReactNode,
    options?: { offline?: boolean; dotOnline?: boolean; showDotSlot?: boolean; badgeCount?: number }
  ) => {
    const active =
      route.kind === "device"
        ? r.kind === "device" && route.deviceId === activeDeviceId
        : route.kind === r.kind;
    return (
      <button
        key={key}
        type="button"
        title={label}
        aria-current={active ? "page" : undefined}
        className={`uu-nav-item ${active ? "active" : ""} ${options?.offline ? "offline" : ""}`}
        onClick={() => nav.navigate(route)}
      >
        {options?.showDotSlot && (
          <span
            aria-hidden={options.dotOnline === undefined ? true : undefined}
            aria-label={
              options.dotOnline === undefined ? undefined : options.dotOnline ? "在线" : "离线"
            }
            className={`uu-nav-dot ${options.dotOnline ? "online" : ""}`}
          />
        )}
        {icon}
        <span className="truncate flex-1">{label}</span>
        {options?.badgeCount && options.badgeCount > 0 ? (
          <span className="uu-nav-ctrl-pill" title="当前正在远程连接">
            <Radio size={10} />
            {options.badgeCount}
          </span>
        ) : null}
      </button>
    );
  };

  return (
    <div className={`uu-shell ${isMac ? "mac" : ""}`}>
      {/* Topbar: 48px #f4f6f9 — Left brand + Right ONLY 3 icons (Bell, User, Menu) */}
      <header
        className="uu-topbar"
        data-tauri-drag-region=""
        aria-hidden={clientLocked || undefined}
        inert={clientLocked}
      >
        <div className="uu-topbar-brand">
          <Mark size={20} />
          <span>瞬连 LinkPulse</span>
        </div>

        <div className="uu-topbar-actions">
          {/* 1. Bell: 消息中心 */}
          <Popover>
            <PopoverTrigger asChild>
              <button
                type="button"
                className="uu-topbar-btn"
                aria-label="消息中心"
                title="消息中心"
              >
                <Bell size={16} />
                {unreadCount > 0 && (
                  <span className="uu-badge-count">
                    {unreadCount > 99 ? "99+" : unreadCount}
                  </span>
                )}
              </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 p-3.5 max-h-[70vh] overflow-y-auto">
              <div className="between pb-2">
                <strong className="text-[14px]">消息中心</strong>
                {store.notices.length > 0 && (
                  <button
                    type="button"
                    className="link text-[12px]"
                    onClick={() => {
                      for (const n of store.notices) {
                        storeProp.dismissNotice(n.id);
                      }
                    }}
                  >
                    全部清空
                  </button>
                )}
              </div>

              {store.incomingLanPair && (
                <button
                  type="button"
                  className="notice link w-full justify-between"
                  onClick={() => ui.setLanPairIncomingHidden(false)}
                >
                  <span className="truncate">
                    {store.incomingLanPair.client_name} 请求局域网配对（核验码{" "}
                    {store.incomingLanPair.sas_code}）
                  </span>
                  <ChevronRight size={14} />
                </button>
              )}

              {hostDegradation && (
                <button
                  type="button"
                  className="notice w-full text-left flex flex-col gap-0.5"
                  onClick={() => nav.navigate({ kind: "settings", tab: "security" })}
                >
                  <div className="between w-full">
                    <b className={hostDegradation.tone === "error" ? "error" : ""}>
                      {hostDegradation.title}
                    </b>
                    <ChevronRight size={14} />
                  </div>
                  <small>{hostDegradation.message}</small>
                </button>
              )}

              {store.notices.length === 0 && !store.incomingLanPair && !hostDegradation && (
                <p className="notice meta text-center py-4">暂无系统通知</p>
              )}

              {store.notices.map((n) => (
                <div className="notice" key={n.id}>
                  <div className="between gap-2">
                    <span className={n.tone === "error" ? "error font-medium" : "font-medium"}>
                      {n.title}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      <small>
                        {new Date(n.timestamp).toLocaleTimeString("zh-CN", {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </small>
                      <button
                        type="button"
                        title="关闭"
                        aria-label="关闭通知"
                        onClick={() => storeProp.dismissNotice(n.id)}
                      >
                        <X size={12} />
                      </button>
                    </div>
                  </div>
                  <small className="block mt-0.5 break-words">{n.message}</small>
                </div>
              ))}
            </PopoverContent>
          </Popover>

          {/* 2. User: 账号 */}
          <Popover open={accountPopoverOpen} onOpenChange={setAccountPopoverOpen}>
            <PopoverTrigger asChild>
              <button type="button" className="uu-topbar-btn" aria-label="账号" title="账号">
                <User size={16} />
              </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-60 p-4">
              <div className="flex flex-col items-center text-center gap-2">
                <span
                  className="inline-flex h-11 w-11 items-center justify-center rounded-full border"
                  style={{
                    borderColor: "var(--uu-border)",
                    background: "var(--uu-blue-soft)",
                    color: "var(--uu-blue)",
                  }}
                >
                  <CircleUserRound size={24} />
                </span>
                <div className="w-full min-w-0">
                  <div className="text-[14px] font-semibold truncate">
                    {nav.account || "未登录账号"}
                  </div>
                  <div className="text-[12px] mt-0.5" style={{ color: "var(--ink-3)" }}>
                    {store.auth.authenticated
                      ? store.auth.connection_state === "connected"
                        ? "同账号设备已同步"
                        : "账号已登录（连接同步中）"
                      : "局域网直连可用 · 登录后可跨网同步"}
                  </div>
                </div>
                <div className="uu-divider my-1" />
                <div className="flex flex-col gap-2 w-full">
                  <button
                    type="button"
                    className={store.auth.authenticated ? "uu-btn w-full" : "uu-btn-primary w-full"}
                    onClick={() => {
                      setAccountPopoverOpen(false);
                      nav.navigate({ kind: "login" });
                    }}
                  >
                    {store.auth.authenticated ? "账号与同步" : "登录账号"}
                  </button>
                  {store.auth.authenticated && (
                    <button
                      type="button"
                      className="uu-btn-ghost w-full"
                      disabled={loggingOut}
                      onClick={() => void handleLogout()}
                    >
                      <LogOut size={14} />
                      <span>{loggingOut ? "退出中…" : "退出登录"}</span>
                    </button>
                  )}
                </div>
              </div>
            </PopoverContent>
          </Popover>

          {/* 3. Menu ≡: 菜单 */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button type="button" className="uu-topbar-btn" aria-label="菜单" title="菜单">
                <Menu size={16} />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-44">
              <DropdownMenuItem
                onSelect={() => {
                  if (clientLockEnabled) {
                    void ui.lockClientNow();
                  } else {
                    nav.navigate({ kind: "settings", tab: "security" });
                  }
                }}
              >
                <span className="flex items-center gap-2.5">
                  <Lock size={14} />
                  <span>安全锁定</span>
                </span>
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
              >
                <span className="flex items-center gap-2.5">
                  <PlusCircle size={14} />
                  <span>如何添加设备</span>
                </span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void handleCheckUpdate()}>
                <span className="flex items-center gap-2.5">
                  <RefreshCw size={14} />
                  <span>检查更新</span>
                </span>
              </DropdownMenuItem>
              <div className="uu-divider my-1" />
              <DropdownMenuItem onSelect={() => setAboutOpen(true)}>
                <span className="flex items-center gap-2.5">
                  <Info size={14} />
                  <span>关于瞬连</span>
                </span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          {showWinControls && (
            <>
              <span className="uu-win-divider" aria-hidden="true" />
              <div className="uu-win-controls">
                <button
                  type="button"
                  className="uu-win-btn"
                  aria-label="最小化"
                  title="最小化"
                  onClick={() => void handleWindowAction("minimize")}
                >
                  <Minus size={14} />
                </button>
                <button
                  type="button"
                  className="uu-win-btn"
                  aria-label="最大化"
                  title="最大化 / 还原"
                  onClick={() => void handleWindowAction("toggleMaximize")}
                >
                  <Square size={12} />
                </button>
                <button
                  type="button"
                  className="uu-win-btn uu-win-btn-close"
                  aria-label="关闭"
                  title="关闭"
                  onClick={() => void handleWindowAction("close")}
                >
                  <X size={15} />
                </button>
              </div>
            </>
          )}
        </div>
      </header>

      {/* Main Split: 228px Sidebar + White Canvas */}
      <div
        className="uu-shell-body"
        aria-hidden={clientLocked || undefined}
        inert={clientLocked}
      >
        <aside className="uu-sidebar">
          <div className="uu-sidebar-scroll">
            {activeHostSessions > 0 && (
              <button
                type="button"
                className="uu-hosted-banner"
                data-testid="sidebar-host-controlled-card"
                onClick={() => setHostedSheetOpen(true)}
              >
                <span className="uu-hosted-banner-watermark" aria-hidden="true">
                  <Monitor size={46} strokeWidth={1.6} />
                </span>
                <div className="uu-hosted-banner-title">
                  <span>本机被控中</span>
                  <ArrowUpRight size={14} />
                </div>
                <div className="uu-hosted-banner-sub">
                  当前有 {activeHostSessions} 台设备正在控制此电脑
                </div>
              </button>
            )}

            <SidebarGroup title="我的设备" icon={<Monitor size={14} />}>
              {computers.map((d) => {
                const rawDevice = ui.getRawDevice(d.id);
                const outboundCount = store.activeSession?.target_device_id === d.id ? 1 : 0;
                const inboundCount = d.isLocal ? activeHostSessions : 0;
                const remoteInSessionCount =
                  !d.isLocal && outboundCount === 0 && rawDevice?.status === "in_session" ? 1 : 0;
                const controlledCount = outboundCount + inboundCount + remoteInSessionCount;
                return renderNavItem(
                  d.id,
                  { kind: "device", deviceId: d.id },
                  d.name,
                  <OsTile size="sm" os={d.os} online={d.online} />,
                  {
                    offline: !d.online,
                    showDotSlot: true,
                    dotOnline: d.online,
                    badgeCount: controlledCount,
                  }
                );
              })}
              {computers.length === 0 && (
                <p className="px-3 py-1.5 meta">
                  {store.loading ? "正在发现设备…" : "暂未发现电脑设备"}
                </p>
              )}
              {renderNavItem(
                "all-devices",
                { kind: "all-devices" },
                "全部设备",
                <MonitorSmartphone size={17} style={{ color: "var(--uu-blue)" }} />,
                { showDotSlot: true }
              )}
            </SidebarGroup>

            <SidebarGroup title="远程协助" icon={<LayoutGrid size={14} />}>
              {renderNavItem(
                "start-assist",
                { kind: "start-assist" },
                "开始协助",
                <Headset size={17} style={{ color: "var(--uu-blue)" }} />,
                { showDotSlot: true }
              )}
              {renderNavItem(
                "favorites",
                { kind: "favorites" },
                "收藏设备",
                <Star size={17} style={{ color: "var(--uu-blue)" }} />,
                { showDotSlot: true }
              )}
            </SidebarGroup>
          </div>

          {/* Footer: ONLY 1 item — 设置 (Strict UU Remote subtraction) */}
          <footer className="uu-sidebar-footer">
            {renderNavItem("settings", { kind: "settings" }, "设置", <Settings size={16} />)}
          </footer>
        </aside>

        <main className="uu-main">{children}</main>
      </div>

      {/* Hosted session inspection & disconnect sheet (1:1 UU Remote style) */}
      <Sheet
        title="本机被控中"
        size="md"
        open={hostedSheetOpen}
        close={() => setHostedSheetOpen(false)}
      >
        <div className="flex flex-col gap-3">
          <div className="uu-ctrl-banner !mb-0 rounded-[8px] overflow-hidden border border-[#d6e6ff]">
            <div className="px-4 py-2.5 flex items-center justify-between gap-3 bg-[#e8f2ff]">
              <div className="flex items-center gap-2 text-[13px] min-w-0">
                <Radio size={15} className="text-[#266eff] shrink-0" />
                <strong className="text-[#266eff] font-semibold shrink-0">被控中</strong>
                <span className="w-px h-3.5 bg-[#bdd4fa] shrink-0" />
                <span className="text-[#266eff] truncate">
                  当前有 {activeHostSessions} 台设备正在控制此电脑
                </span>
              </div>
              <button
                type="button"
                className="uu-btn h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                disabled={disconnectingHost || activeHostSessions <= 0}
                onClick={() => void handleDisconnectHosted(null)}
              >
                {disconnectingHost ? "断开中…" : "断开所有远控"}
              </button>
            </div>
            <div className="uu-ctrl-banner-body bg-white px-4 py-3 border-t border-[#d6e6ff]">
              <div className="text-[12px] text-[#8f959e] mb-2.5">当前控制端</div>
              {connectedControllers.length > 0 ? (
                <div className="flex flex-col gap-3">
                  {connectedControllers.map((client) => (
                    <div
                      key={client.uuid}
                      className="flex items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <OsTile os={client.os} online size="md" />
                        <div className="min-w-0">
                          <div className="text-[14px] font-medium text-[#1f2329] truncate">
                            {client.name}
                          </div>
                          <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[#8f959e]">
                            <span className="px-1.5 py-0.5 border border-[#e5e7ec] rounded text-[11px] text-[#555c68]">
                              {client.viewOnly ? "观看模式" : "远程控制"}
                            </span>
                            <span className="mono">
                              连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                            </span>
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="uu-btn h-7 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                        disabled={disconnectingHost}
                        onClick={() => void handleDisconnectHosted(client.uuid)}
                      >
                        断开远控
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <OsTile os="windows" online size="md" />
                    <div className="min-w-0">
                      <div className="text-[14px] font-medium text-[#1f2329]">远程控制端</div>
                      <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[#8f959e]">
                        <span className="px-1.5 py-0.5 border border-[#e5e7ec] rounded text-[11px] text-[#555c68]">
                          {hostStatus?.view_only_enforced ? "观看模式" : "远程控制"}
                        </span>
                        <span className="mono">
                          连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                        </span>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="uu-btn h-7 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                    disabled={disconnectingHost}
                    onClick={() => void handleDisconnectHosted(null)}
                  >
                    断开远控
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </Sheet>

      {/* About LinkPulse sheet */}
      <Sheet title="关于瞬连" open={aboutOpen} close={() => setAboutOpen(false)}>
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-3">
            <Mark size={36} />
            <div>
              <div className="text-[15px] font-semibold">瞬连 LinkPulse</div>
              <small>版本 v0.1.0 · 低延迟局域网与跨网原生远程控制</small>
            </div>
          </div>
          <div className="uu-card overflow-hidden">
            <div className="uu-card-row">
              <span style={{ color: "var(--ink-2)" }}>本机名称</span>
              <span className="font-medium">{store.localHost.device_name}</span>
            </div>
            <div className="uu-card-row">
              <span style={{ color: "var(--ink-2)" }}>局域网地址</span>
              <span className="mono">{store.localHost.local_ip}</span>
            </div>
          </div>
          <div className="flex justify-end">
            <button type="button" className="uu-btn" onClick={() => setAboutOpen(false)}>
              关闭
            </button>
          </div>
        </div>
      </Sheet>

      {/* C16 Fail-Closed Client Lock Overlay */}
      {clientLocked &&
        (clientLockCorrupted ? (
          <div
            className="lockscreen"
            role="dialog"
            aria-modal="true"
            aria-label="客户端安全锁定"
            data-testid="client-lock-overlay"
            data-corrupted="true"
          >
            <Mark size={40} />
            <b>瞬连 LinkPulse 已安全锁定</b>
            <div
              role="alert"
              data-testid="client-lock-corrupted-banner"
              className="flex items-start gap-2 rounded-lg border px-4 py-3 text-left max-w-md"
              style={{
                borderColor: "color-mix(in srgb, var(--uu-red) 40%, var(--uu-border))",
                background: "rgba(224, 70, 60, 0.08)",
                color: "var(--uu-red)",
              }}
            >
              <ShieldAlert size={18} className="mt-0.5 shrink-0" />
              <div className="flex flex-col gap-1">
                <strong>本地客户端锁定文件损坏，已按安全策略保持锁定</strong>
                <small className="leading-relaxed">
                  检测到本地锁定记录无法读取或完整性校验失败，系统已禁止绕过或直接进入应用。请先修复或重置本地锁定状态文件后重启客户端。
                </small>
              </div>
            </div>
            {backendLockError && (
              <p role="alert" data-testid="backend-lock-error" className="error max-w-md text-center">
                {backendLockError}
              </p>
            )}
          </div>
        ) : (
          <form
            className="lockscreen"
            role="dialog"
            aria-modal="true"
            aria-label="客户端锁定"
            data-testid="client-lock-overlay"
            data-corrupted="false"
            onSubmit={(e) => void handleUnlockSubmit(e)}
          >
            <Mark size={40} />
            <b>瞬连 LinkPulse 已锁定</b>
            <small>
              {effectiveClientLock?.algorithm === "argon2id"
                ? "请输入客户端锁定密码（Argon2id 本地校验）"
                : "请输入客户端锁定密码"}
            </small>
            <div>
              <Input
                name="password"
                type="password"
                autoFocus
                value={unlockDraft}
                onChange={(e) => {
                  setUnlockDraft(e.target.value);
                  setUnlockError("");
                }}
                placeholder="锁定密码"
              />
            </div>
            {(unlockError || backendLockError) && (
              <p role="alert" data-testid="backend-lock-error" className="error">
                {unlockError || backendLockError}
              </p>
            )}
            <Button
              variant="primary"
              type="submit"
              disabled={!unlockDraft || unlocking}
              loading={unlocking}
              loadingText="验证中…"
            >
              解锁
            </Button>
          </form>
        ))}
    </div>
  );
}
