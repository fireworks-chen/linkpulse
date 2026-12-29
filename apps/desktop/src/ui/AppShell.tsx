import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  ArrowUpRight,
  Bell,
  ChevronDown,
  ChevronRight,
  CircleUserRound,
  Headset,
  Info,
  Lock,
  LogOut,
  Menu,
  Minus,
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
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Input,
  Popover,
  PopoverContent,
  PopoverTrigger,
  UtilityCard,
  isMacPlatform,
  useToast,
} from "./kit";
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
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(true);
  return (
    <section className="lp-nav-group">
      <button
        type="button"
        className="lp-grp-hd"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
      >
        <span>{title}</span>
        <ChevronDown
          size={13}
          style={{
            color: "var(--lp-ink-48)",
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

  const isMac = isMacPlatform();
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
    options?: {
      offline?: boolean;
      dotOnline?: boolean;
      showDotSlot?: boolean;
      badgeCount?: number;
      glyph?: boolean;
    }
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
        className={`lp-nav-item ${active ? "active" : ""} ${options?.offline ? "off" : ""}`}
        onClick={() => nav.navigate(route)}
      >
        {options?.showDotSlot && (
          <span
            aria-hidden={options.dotOnline === undefined ? true : undefined}
            aria-label={
              options.dotOnline === undefined ? undefined : options.dotOnline ? "在线" : "离线"
            }
            className={`lp-nav-dot ${
              options.dotOnline === undefined ? "" : options.dotOnline ? "on" : "off"
            }`}
          />
        )}
        {options?.glyph ? <span className="lp-nav-ic-glyph">{icon}</span> : icon}
        <span className="truncate flex-1 min-w-0">{label}</span>
        {options?.badgeCount && options.badgeCount > 0 ? (
          <span className="lp-ctrl-pill" title="当前正在远程连接">
            <Radio size={10} />
            {options.badgeCount}
          </span>
        ) : null}
      </button>
    );
  };

  /** Shared 3-icon action cluster (Bell / User / Menu ≡) rendered in Windows black nav OR macOS frosted pill */
  const renderUtilityActions = (surface: "dark" | "light") => {
    const btnCls = surface === "dark" ? "lp-nav-ic" : "lp-frosted-ic";
    const badgeCls = surface === "dark" ? "lp-nav-ic-badge" : "lp-frosted-badge";
    return (
      <>
        {/* 1. Bell: 消息中心 */}
        <Popover>
          <PopoverTrigger asChild>
            <button type="button" className={btnCls} aria-label="消息中心" title="消息中心">
              <Bell size={15} />
              {unreadCount > 0 && (
                <span className={badgeCls}>{unreadCount > 99 ? "99+" : unreadCount}</span>
              )}
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-80 p-0 max-h-[70vh] overflow-y-auto">
            <div className="between px-4 py-3 border-b border-[var(--lp-divider-soft)] bg-[var(--lp-parchment)]">
              <strong className="text-[13px] font-semibold text-[var(--lp-ink)]">消息中心</strong>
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
            <div className="p-3">
              {store.incomingLanPair && (
                <button
                  type="button"
                  className="lp-notice w-full text-left flex-row items-center justify-between hover:bg-[var(--lp-pearl)]"
                  onClick={() => ui.setLanPairIncomingHidden(false)}
                >
                  <span className="truncate text-[var(--lp-primary)] font-semibold">
                    {store.incomingLanPair.client_name} 请求局域网配对（核验码{" "}
                    {store.incomingLanPair.sas_code}）
                  </span>
                  <ChevronRight size={14} className="text-[var(--lp-primary)] shrink-0" />
                </button>
              )}

              {hostDegradation && (
                <button
                  type="button"
                  className="lp-notice w-full text-left"
                  onClick={() => nav.navigate({ kind: "settings", tab: "security" })}
                >
                  <div className="between w-full">
                    <b className={hostDegradation.tone === "error" ? "error" : ""}>
                      {hostDegradation.title}
                    </b>
                    <ChevronRight size={14} />
                  </div>
                  <small className="text-[var(--lp-ink-48)]">{hostDegradation.message}</small>
                </button>
              )}

              {store.notices.length === 0 && !store.incomingLanPair && !hostDegradation && (
                <p className="lp-fine text-center py-6 m-0">暂无系统通知</p>
              )}

              {store.notices.map((n) => (
                <div className="lp-notice" key={n.id}>
                  <div className="between gap-2">
                    <span className={n.tone === "error" ? "error font-semibold" : "font-semibold"}>
                      {n.title}
                    </span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <small className="text-[var(--lp-ink-48)]">
                        {new Date(n.timestamp).toLocaleTimeString("zh-CN", {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </small>
                      <button
                        type="button"
                        title="关闭"
                        aria-label="关闭通知"
                        className="border-0 bg-transparent text-[var(--lp-ink-48)] hover:text-[var(--lp-ink)] inline-flex"
                        onClick={() => storeProp.dismissNotice(n.id)}
                      >
                        <X size={12} />
                      </button>
                    </div>
                  </div>
                  <small className="block break-words text-[var(--lp-ink-48)]">{n.message}</small>
                </div>
              ))}
            </div>
          </PopoverContent>
        </Popover>

        {/* 2. User: 账号卡 (Stitch 05) */}
        <Popover open={accountPopoverOpen} onOpenChange={setAccountPopoverOpen}>
          <PopoverTrigger asChild>
            <button type="button" className={btnCls} aria-label="账号" title="账号">
              <User size={15} />
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-64 p-5">
            <div className="flex flex-col items-center text-center gap-2.5">
              <span className="inline-flex h-[52px] w-[52px] items-center justify-center rounded-full border border-[var(--lp-hairline)] bg-[var(--lp-parchment)] text-[var(--lp-primary)]">
                <CircleUserRound size={26} />
              </span>
              <div className="w-full min-w-0">
                <div className="text-[15px] font-semibold text-[var(--lp-ink)] truncate">
                  {nav.account || "未登录账号"}
                </div>
                <div className="text-[12px] text-[var(--lp-ink-48)] mt-1">
                  {store.auth.authenticated
                    ? store.auth.connection_state === "connected"
                      ? "同账号设备已同步"
                      : "账号已登录（连接同步中）"
                    : "局域网直连可用 · 登录后可跨网同步"}
                </div>
              </div>
              <div className="w-full h-px bg-[var(--lp-divider-soft)] my-1" />
              <div className="flex flex-col gap-2 w-full">
                <Button
                  variant={store.auth.authenticated ? "pearl" : "primary"}
                  size="sm"
                  pill
                  fullWidth
                  onClick={() => {
                    setAccountPopoverOpen(false);
                    nav.navigate({ kind: "login" });
                  }}
                >
                  {store.auth.authenticated ? "账号与同步" : "登录账号"}
                </Button>
                {store.auth.authenticated && (
                  <Button
                    variant="ghost"
                    size="sm"
                    fullWidth
                    disabled={loggingOut}
                    onClick={() => void handleLogout()}
                  >
                    <LogOut size={14} />
                    <span>{loggingOut ? "退出中…" : "退出登录"}</span>
                  </Button>
                )}
              </div>
            </div>
          </PopoverContent>
        </Popover>

        {/* 3. Menu ≡: 顶部菜单 (Stitch 05) */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button type="button" className={btnCls} aria-label="菜单" title="菜单">
              <Menu size={15} />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-48">
            <DropdownMenuLabel>瞬连 LinkPulse</DropdownMenuLabel>
            <DropdownMenuItem
              onSelect={() => {
                if (clientLockEnabled) {
                  void ui.lockClientNow();
                } else {
                  nav.navigate({ kind: "settings", tab: "security" });
                }
              }}
            >
              <Lock size={14} />
              <span>安全锁定</span>
            </DropdownMenuItem>
            <DropdownMenuItem
              onSelect={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
            >
              <PlusCircle size={14} />
              <span>如何添加设备</span>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => void handleCheckUpdate()}>
              <RefreshCw size={14} />
              <span>检查更新</span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => setAboutOpen(true)}>
              <Info size={14} />
              <span>关于瞬连</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>
    );
  };

  return (
    <div className={`lp-shell ${isMac ? "mac" : "win"}`}>
      {/* Stitch 01: Windows / Cross-platform 44px Pure Black Apple Global Nav */}
      {!isMac && (
        <header
          className="lp-global-nav"
          data-tauri-drag-region=""
          aria-hidden={clientLocked || undefined}
          inert={clientLocked}
        >
          <div className="lp-brand">
            <Mark size={22} surface="dark" />
            <span>瞬连 LinkPulse</span>
          </div>

          <div className="lp-nav-actions">
            {renderUtilityActions("dark")}

            {showWinControls && (
              <>
                <span className="lp-nav-sep" aria-hidden="true" />
                <div className="lp-win-controls">
                  <button
                    type="button"
                    className="lp-win-btn"
                    aria-label="最小化"
                    title="最小化"
                    onClick={() => void handleWindowAction("minimize")}
                  >
                    <Minus size={13} />
                  </button>
                  <button
                    type="button"
                    className="lp-win-btn"
                    aria-label="最大化"
                    title="最大化 / 还原"
                    onClick={() => void handleWindowAction("toggleMaximize")}
                  >
                    <Square size={11} />
                  </button>
                  <button
                    type="button"
                    className="lp-win-btn lp-win-btn-close"
                    aria-label="关闭"
                    title="关闭"
                    onClick={() => void handleWindowAction("close")}
                  >
                    <X size={14} />
                  </button>
                </div>
              </>
            )}
          </div>
        </header>
      )}

      {/* Main Split: 248px Pure White Sidebar + #f5f5f7 Apple Parchment Canvas */}
      <div
        className="lp-workspace"
        aria-hidden={clientLocked || undefined}
        inert={clientLocked}
      >
        <aside className="lp-sidebar">
          {isMac && (
            <div className="lp-mac-sidebar-head" data-tauri-drag-region="">
              <span className="lp-mac-sidebar-brand">瞬连 LinkPulse</span>
            </div>
          )}

          {/* Stitch 02: Dark #272729 Sidebar Card when Local Host is Controlled */}
          {activeHostSessions > 0 && (
            <button
              type="button"
              className="lp-side-hosted-card"
              data-testid="sidebar-host-controlled-card"
              onClick={() => setHostedSheetOpen(true)}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-display text-[16px] font-semibold tracking-[-0.224px] text-white">
                  本机被控中
                </span>
                <ArrowUpRight size={15} className="text-[var(--lp-primary-on-dark)] shrink-0" />
              </div>
              <div className="text-[12px] text-[var(--lp-body-muted)] mt-1.5 leading-snug">
                当前有 {activeHostSessions} 台设备正在控制此电脑
              </div>
            </button>
          )}

          <div className="lp-side-scroll">
            <SidebarGroup title="我的设备">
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
                <p className="px-3 py-1.5 lp-fine m-0">
                  {store.loading ? "正在发现设备…" : "暂未发现电脑设备"}
                </p>
              )}
              {renderNavItem(
                "all-devices",
                { kind: "all-devices" },
                "全部设备",
                <MonitorSmartphone size={14} />,
                { showDotSlot: true, glyph: true }
              )}
            </SidebarGroup>

            <SidebarGroup title="远程协助">
              {renderNavItem(
                "start-assist",
                { kind: "start-assist" },
                "开始协助",
                <Headset size={14} />,
                { showDotSlot: true, glyph: true }
              )}
              {renderNavItem(
                "favorites",
                { kind: "favorites" },
                "收藏设备",
                <Star size={14} />,
                { showDotSlot: true, glyph: true }
              )}
            </SidebarGroup>
          </div>

          <footer className="lp-side-ft">
            {renderNavItem("settings", { kind: "settings" }, "设置", <Settings size={14} />, {
              showDotSlot: true,
              glyph: true,
            })}
          </footer>
        </aside>

        <div className="lp-main-area">
          {/* Stitch 02: macOS floating frosted utility capsule topbar */}
          {isMac && (
            <div className="lp-mac-topbar" data-tauri-drag-region="">
              <div className="lp-frosted-pill">{renderUtilityActions("light")}</div>
            </div>
          )}

          <main className="flex-1 min-h-0 overflow-hidden">{children}</main>
        </div>
      </div>

      {/* Hosted session inspection & disconnect sheet (Apple Dark-Header Card) */}
      <Sheet
        title="本机被控中"
        size="md"
        open={hostedSheetOpen}
        close={() => setHostedSheetOpen(false)}
      >
        <UtilityCard>
          <div className="lp-ctrl-top">
            <div className="flex items-center gap-2.5 text-[13.5px] min-w-0">
              <Radio size={15} className="text-[var(--lp-primary-on-dark)] shrink-0" />
              <strong className="font-semibold text-white shrink-0">被控中</strong>
              <span className="text-[var(--lp-body-muted)] truncate">
                当前有 {activeHostSessions} 台设备正在控制此电脑
              </span>
            </div>
            <Button
              variant="pearl"
              size="xs"
              disabled={disconnectingHost || activeHostSessions <= 0}
              onClick={() => void handleDisconnectHosted(null)}
            >
              {disconnectingHost ? "断开中…" : "断开所有远控"}
            </Button>
          </div>
          <div className="lp-ctrl-body">
            <div className="lp-fine mb-3">当前控制端</div>
            {connectedControllers.length > 0 ? (
              <div className="flex flex-col gap-3">
                {connectedControllers.map((client) => (
                  <div key={client.uuid} className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <OsTile os={client.os} online size="md" />
                      <div className="min-w-0">
                        <div className="text-[14px] font-semibold text-[var(--lp-ink)] truncate">
                          {client.name}
                        </div>
                        <div className="flex items-center gap-2 mt-1 text-[12px] text-[var(--lp-ink-48)]">
                          <span className="px-2 py-0.5 rounded-full border border-[var(--lp-hairline)] text-[11px] text-[var(--lp-ink-80)]">
                            {client.viewOnly ? "观看模式" : "远程控制"}
                          </span>
                          <span className="lp-mono">
                            连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                          </span>
                        </div>
                      </div>
                    </div>
                    <Button
                      variant="pearl"
                      size="xs"
                      disabled={disconnectingHost}
                      onClick={() => void handleDisconnectHosted(client.uuid)}
                    >
                      断开远控
                    </Button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <OsTile os="windows" online size="md" />
                  <div className="min-w-0">
                    <div className="text-[14px] font-semibold text-[var(--lp-ink)]">远程控制端</div>
                    <div className="flex items-center gap-2 mt-1 text-[12px] text-[var(--lp-ink-48)]">
                      <span className="px-2 py-0.5 rounded-full border border-[var(--lp-hairline)] text-[11px] text-[var(--lp-ink-80)]">
                        {hostStatus?.view_only_enforced ? "观看模式" : "远程控制"}
                      </span>
                      <span className="lp-mono">
                        连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                      </span>
                    </div>
                  </div>
                </div>
                <Button
                  variant="pearl"
                  size="xs"
                  disabled={disconnectingHost}
                  onClick={() => void handleDisconnectHosted(null)}
                >
                  断开远控
                </Button>
              </div>
            )}
          </div>
        </UtilityCard>
      </Sheet>

      {/* About LinkPulse sheet */}
      <Sheet title="关于瞬连" open={aboutOpen} close={() => setAboutOpen(false)}>
        <div className="flex flex-col gap-4">
          <div className="flex items-center gap-3.5">
            <Mark size={38} surface="light" />
            <div>
              <div className="text-[16px] font-semibold text-[var(--lp-ink)]">瞬连 LinkPulse</div>
              <div className="lp-fine mt-0.5">版本 v0.1.0 · 低延迟局域网与跨网原生远程控制</div>
            </div>
          </div>
          <div className="grouped">
            <div className="between">
              本机名称
              <span className="font-semibold">{store.localHost.device_name}</span>
            </div>
            <div className="between">
              局域网地址
              <span className="lp-mono">{store.localHost.local_ip}</span>
            </div>
          </div>
          <div className="flex justify-end">
            <Button variant="pearl" size="sm" onClick={() => setAboutOpen(false)}>
              关闭
            </Button>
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
            <Mark size={44} surface="light" />
            <b className="text-[20px] font-semibold">瞬连 LinkPulse 已安全锁定</b>
            <div
              role="alert"
              data-testid="client-lock-corrupted-banner"
              className="flex items-start gap-2.5 rounded-[14px] border px-4 py-3.5 text-left max-w-md"
              style={{
                borderColor: "var(--lp-danger-border)",
                background: "var(--lp-danger-soft)",
                color: "var(--lp-danger)",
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
            <Mark size={44} surface="light" />
            <b className="text-[20px] font-semibold">瞬连 LinkPulse 已锁定</b>
            <small className="lp-caption">
              {effectiveClientLock?.algorithm === "argon2id"
                ? "请输入客户端锁定密码（Argon2id 本地校验）"
                : "请输入客户端锁定密码"}
            </small>
            <div className="w-72">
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
