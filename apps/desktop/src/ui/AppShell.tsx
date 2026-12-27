import { useState, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Button, Input, Popover, PopoverContent, PopoverTrigger, Switch } from "@pikoloo/darwin-ui";
import {
  ArrowLeft,
  Bell,
  ChevronDown,
  ChevronRight,
  CircleUserRound,
  Headset,
  Lock,
  MonitorSmartphone,
  Moon,
  PanelLeft,
  QrCode,
  RefreshCw,
  Settings,
  ShieldAlert,
  Smartphone,
  Star,
  Sun,
  X,
} from "lucide-react";
import { isClientLockedError } from "../lib/tauriBridge";
import {
  degradationInfo,
  IconButton,
  isHostControllerOnly,
  Mark,
  OsTile,
  useDesktopUi,
} from "./OsIcon";
import { desktopStore, useDesktopStore, type DesktopStore } from "./store";
import type { AppNavActions, UiRoute } from "./types";

function Group({ title, children, mini }: { title: string; children: ReactNode; mini: boolean }) {
  const [open, setOpen] = useState(true);
  return (
    <section className="nav-group">
      {!mini && (
        <button className="group-title" onClick={() => setOpen(!open)} aria-expanded={open}>
          {title}
          <ChevronDown size={14} style={{ transform: open ? "none" : "rotate(-90deg)" }} />
        </button>
      )}
      <AnimatePresence initial={false}>
        {(open || mini) && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.18 }}
            className="overflow-hidden"
          >
            {children}
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}

const titles: Record<UiRoute["kind"], string> = {
  device: "我的设备",
  "all-devices": "全部设备",
  "start-assist": "开始协助",
  favorites: "收藏设备",
  settings: "设置",
  "mobile-preview": "移动端设计预览",
  login: "账号",
  "file-transfer": "文件传输",
  "port-forwarding": "端口映射",
  terminal: "终端",
  session: "远控中",
};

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
  const [mini, setMini] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [togglingHost, setTogglingHost] = useState(false);
  const [unlockDraft, setUnlockDraft] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState("");

  const { route: r } = nav;
  const tool = r.kind === "file-transfer" || r.kind === "port-forwarding" || r.kind === "terminal";
  const id = "deviceId" in r ? r.deviceId : "";
  const back: UiRoute = (tool && r.source) || (id ? { kind: "device", deviceId: id } : { kind: "all-devices" });
  const selected = nav.devices.find((d) => d.id === id) ?? (id ? nav.target(id) : undefined);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const allowRemoteOn = hostStatus?.allow_remote ?? store.localHost.allow_remote;
  const activeHostSessions = hostStatus?.active_sessions ?? store.localHost.active_sessions;
  const hostNeedsAttention = Boolean(
    hostStatus?.degradation || (hostStatus?.missing_permissions.length ?? 0) > 0
  );
  const hostDegradation = degradationInfo(hostStatus?.degradation);
  const hasUnreadBell = Boolean(
    store.incomingLanPair || store.notices.length > 0 || hostNeedsAttention
  );
  const effectiveClientLock = ui.clientLockState ?? store.clientLock;
  const clientLockCorrupted = Boolean(
    ui.clientLockState?.corrupted || store.clientLock?.corrupted
  );
  const clientLocked =
    clientLockCorrupted ||
    Boolean(ui.clientLockState?.locked || store.clientLock?.locked);
  const clientLockEnabled = Boolean(
    effectiveClientLock?.enabled || clientLockCorrupted
  );
  const backendLockError =
    store.lastError && isClientLockedError(store.lastError)
      ? store.lastError
      : store.notices.find(
          (n) => n.tone === "error" && isClientLockedError(n.message)
        )?.message ?? null;
  const computers = nav.devices.filter((d) => d.category === "computer");

  const handleToggleAllowRemote = async (checked: boolean) => {
    if (controllerOnly || togglingHost) return;
    setTogglingHost(true);
    try {
      await ui.toggleAllowRemote(checked);
    } catch {
      // Toast surfaced inside toggleAllowRemote
    } finally {
      setTogglingHost(false);
    }
  };

  const handleRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await ui.refreshDevicesList();
    } catch {
      // Toast surfaced inside refreshDevicesList
    } finally {
      setRefreshing(false);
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

  const row = (route: UiRoute, label: string, icon: ReactNode, suffix?: ReactNode) => {
    const active = route.kind === "device" ? r.kind === "device" && route.deviceId === id : route.kind === r.kind;
    return (
      <button
        key={route.kind === "device" ? route.deviceId : route.kind}
        title={label}
        aria-current={active ? "page" : undefined}
        className="nav-row"
        onClick={() => nav.navigate(route)}
      >
        {active && (
          <motion.i
            layoutId="sidebar-selection"
            transition={{ type: "spring", stiffness: 440, damping: 36 }}
          />
        )}
        {icon}
        {!mini && (
          <>
            <span className="truncate flex-1">{label}</span>
            {suffix}
          </>
        )}
      </button>
    );
  };

  return (
    <div
      className={`shell ${mini ? "mini" : ""} ${typeof navigator !== "undefined" && /Mac/.test(navigator.platform) ? "mac" : ""}`}
    >
      <motion.aside
        animate={{ width: mini ? 66 : 232 }}
        initial={false}
        transition={{ type: "spring", stiffness: 350, damping: 35 }}
        aria-hidden={clientLocked || undefined}
        inert={clientLocked}
      >
        <div className="logo-row" data-tauri-drag-region="">
          <Mark />
          {!mini && <strong>瞬连 LinkPulse</strong>}
        </div>
        <nav>
          <Group title="我的设备" mini={mini}>
            {computers.map((d) =>
              row(
                { kind: "device", deviceId: d.id },
                d.name,
                <span className="nav-os">
                  <OsTile size="sm" os={d.os} online={d.online} />
                  <i
                    aria-label={d.online ? "在线" : "离线"}
                    className={d.online ? "dot live" : "dot"}
                  />
                </span>,
                d.isLocal && <small>本机</small>
              )
            )}
            {!mini && computers.length === 0 && (
              <p className="px-3 py-1.5 meta">
                {store.loading ? "正在发现设备…" : "暂未发现电脑设备"}
              </p>
            )}
            {row({ kind: "all-devices" }, "全部设备", <MonitorSmartphone />)}
          </Group>
          <Group title="远程协助" mini={mini}>
            {row({ kind: "start-assist" }, "开始协助", <Headset />)}
            {row({ kind: "favorites" }, "收藏设备", <Star />)}
          </Group>
        </nav>
        <footer>
          {activeHostSessions > 0 && (
            <button
              className="link mb-2"
              onClick={() => void ui.disconnectActiveHostSession(null)}
            >
              {mini ? "断开" : `本机被控中 (${activeHostSessions}) · 断开`}
            </button>
          )}
          {store.activeSession && (
            <button
              className="link mb-2"
              onClick={() => void storeProp.stopSession()}
            >
              {mini ? "断流" : "原生会话运行中 · 断开"}
            </button>
          )}
          <div
            className="permission"
            title={
              controllerOnly
                ? "当前设备仅支持主控模式，不支持开启本机被远程"
                : `本机地址 ${store.localHost.local_ip}`
            }
          >
            {!mini && (
              <span className="truncate">
                {controllerOnly ? "仅主控模式" : "本机允许被远程"}
              </span>
            )}
            <Switch
              aria-label="本机允许被远程"
              checked={allowRemoteOn}
              disabled={controllerOnly || togglingHost}
              onChange={(checked) => void handleToggleAllowRemote(checked)}
            />
          </div>
          {row(
            { kind: "settings" },
            "设置",
            <Settings />,
            hostNeedsAttention ? <i className="dot" style={{ background: "var(--red)" }} /> : undefined
          )}
          {row(
            { kind: "login" },
            nav.account || "登录账号",
            <CircleUserRound />,
            store.auth.authenticated ? (
              <i
                className={store.auth.connection_state === "connected" ? "dot live" : "dot"}
                title={`控制服务器：${store.auth.connection_state}`}
              />
            ) : (
              <ChevronRight size={14} />
            )
          )}
        </footer>
      </motion.aside>

      <div className="workspace" aria-hidden={clientLocked || undefined} inert={clientLocked}>
        <header data-tauri-drag-region="">
          <IconButton
            title={mini ? "展开侧边栏" : "收起侧边栏"}
            icon={PanelLeft}
            onClick={() => setMini(!mini)}
          />
          <span className="divider" />
          {tool && (
            <button className="back" onClick={() => nav.navigate(back)}>
              <ArrowLeft size={15} />
              <span className="truncate">
                {back.kind === "session" ? "返回远控" : selected?.name || "全部设备"}
              </span>
              <ChevronRight size={13} />
            </button>
          )}
          <strong>{titles[r.kind]}</strong>
          <div className="ml-auto flex gap-1 items-center">
            <IconButton
              icon={QrCode}
              title="添加设备 / 局域网信任码"
              onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
            />
            <IconButton
              icon={RefreshCw}
              title="刷新设备列表"
              disabled={refreshing}
              onClick={() => void handleRefresh()}
            />
            {clientLockEnabled && (
              <IconButton
                icon={Lock}
                title="立即锁定客户端"
                onClick={() => void ui.lockClientNow()}
              />
            )}
            <IconButton
              icon={Smartphone}
              title="移动端设计预览"
              active={r.kind === "mobile-preview"}
              onClick={() => nav.navigate({ kind: "mobile-preview" })}
            />
            <IconButton
              icon={nav.theme === "light" ? Moon : Sun}
              title="切换外观"
              onClick={() => nav.setTheme(nav.theme === "light" ? "dark" : "light")}
            />
            <Popover>
              <PopoverTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  className="icon-btn relative"
                  aria-label="消息中心"
                  title="消息中心"
                >
                  <Bell size={17} />
                  {hasUnreadBell && <i className="unread" />}
                </Button>
              </PopoverTrigger>
              <PopoverContent glass align="end" className="w-80 p-4 max-h-[70vh] overflow-y-auto">
                <div className="between">
                  <b>消息与诊断中心</b>
                  {store.notices.length > 0 && (
                    <button
                      className="link"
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
                    className="notice w-full text-left flex flex-col gap-0.5"
                    onClick={() => nav.navigate({ kind: "settings", tab: "security" })}
                  >
                    <div className="between">
                      <b className={hostDegradation.tone === "error" ? "error" : ""}>
                        {hostDegradation.title}
                      </b>
                      <ChevronRight size={14} />
                    </div>
                    <small>{hostDegradation.message}</small>
                  </button>
                )}

                {store.notices.length === 0 && !store.incomingLanPair && !hostDegradation && (
                  <p className="notice meta text-center">暂无系统通知</p>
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
          </div>
        </header>
        <main>{children}</main>
      </div>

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
            <Mark />
            <b>瞬连 LinkPulse 已安全锁定</b>
            <div
              role="alert"
              data-testid="client-lock-corrupted-banner"
              className="flex items-start gap-2 rounded-xl border px-4 py-3 text-left max-w-md"
              style={{
                borderColor: "color-mix(in srgb, var(--red) 40%, var(--line))",
                background: "rgba(199, 49, 41, 0.08)",
                color: "var(--red, #c73129)",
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
            <Mark />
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
