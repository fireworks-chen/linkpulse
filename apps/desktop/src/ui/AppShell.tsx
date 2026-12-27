import { useState, type ReactNode } from "react";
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
  Settings,
  Smartphone,
  Star,
  Sun,
} from "lucide-react";
import { INITIAL_NOTIFICATIONS } from "./mockData";
import { IconButton, Mark, OsTile } from "./OsIcon";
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

const titles = {
  device: "我的设备",
  "all-devices": "全部设备",
  "start-assist": "开始协助",
  favorites: "收藏设备",
  settings: "设置",
  "mobile-preview": "手机主控",
  login: "账号",
  "file-transfer": "文件传输",
  "port-forwarding": "端口映射",
  terminal: "终端",
  session: "远控中",
};

export function AppShell({ nav, children }: { nav: AppNavActions; children: ReactNode }) {
  const [mini, setMini] = useState(false);
  const [read, setRead] = useState(false);
  const [locked, setLocked] = useState(false);
  const [error, setError] = useState(false);
  const { route: r, prefs, incoming } = nav;
  const tool = r.kind === "file-transfer" || r.kind === "port-forwarding" || r.kind === "terminal";
  const id = "deviceId" in r ? r.deviceId : "";
  const back: UiRoute = (tool && r.source) || { kind: "device", deviceId: id };
  const selected = nav.devices.find((d) => d.id === id) ?? nav.target(id);
  const phone = nav.devices.find((d) => d.category === "mobile" && d.online)!;
  const row = (route: UiRoute, label: string, icon: ReactNode, suffix?: ReactNode) => {
    const active = route.kind === "device" ? route.deviceId === id : route.kind === r.kind;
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
    <div className={`shell ${mini ? "mini" : ""} ${/Mac/.test(navigator.platform) ? "mac" : ""}`}>
      <motion.aside
        animate={{ width: mini ? 66 : 232 }}
        initial={false}
        transition={{ type: "spring", stiffness: 350, damping: 35 }}
      >
        <div className="logo-row" data-tauri-drag-region="">
          <Mark />
          {!mini && <strong>瞬连 LinkPulse</strong>}
        </div>
        <nav>
          <Group title="我的设备" mini={mini}>
            {nav.devices
              .filter((d) => d.category === "computer")
              .map((d) =>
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
                  d.isLocal && <small>本机</small>,
                ),
              )}
            {row({ kind: "all-devices" }, "全部设备", <MonitorSmartphone />)}
          </Group>
          <Group title="远程协助" mini={mini}>
            {row({ kind: "start-assist" }, "开始协助", <Headset />)}
            {row({ kind: "favorites" }, "收藏设备", <Star />)}
          </Group>
        </nav>
        <footer>
          {incoming && incoming !== "pending" && (
            <button className="link mb-2" onClick={() => nav.setIncoming(null)}>
              {mini ? "断开" : phone.name + " · 断开" + (incoming === "watch" ? "观看" : "控制")}
            </button>
          )}
          <div className="permission" title="本机允许被远程">
            {!mini && "本机允许被远程"}
            <Switch
              aria-label="本机允许被远程"
              checked={prefs.allowRemote}
              onChange={(allowRemote) => nav.configure({ allowRemote })}
            />
          </div>
          {row({ kind: "settings" }, "设置", <Settings />)}
          {row(
            { kind: "login" },
            nav.account || "登录账号",
            <CircleUserRound />,
            <ChevronRight size={14} />,
          )}
        </footer>
      </motion.aside>
      <div className="workspace">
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
              <span className="truncate">{back.kind === "session" ? "返回远控" : selected.name}</span>
              <ChevronRight size={13} />
            </button>
          )}
          <strong>{titles[r.kind]}</strong>
          <div className="ml-auto flex gap-1 items-center">
            {prefs.lock && <IconButton icon={Lock} title="锁定客户端" onClick={() => setLocked(true)} />}
            <IconButton
              icon={Smartphone}
              title="手机主控"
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
                  {(!read || incoming === "pending") && <i className="unread" />}
                </Button>
              </PopoverTrigger>
              <PopoverContent glass align="end" className="w-80 p-4">
                <div className="between">
                  <b>消息中心</b>
                  <button className="link" onClick={() => setRead(true)}>
                    全部已读
                  </button>
                </div>
                {incoming === "pending" && (
                  <button
                    className="notice link"
                    onClick={() =>
                      nav.openOverlay({ kind: "incoming-request", device: phone, sasCode: "734 552" })
                    }
                  >
                    {phone.name} 请求连接本机 <ChevronRight size={14} />
                  </button>
                )}
                {INITIAL_NOTIFICATIONS.map((n) => (
                  <div className="notice" key={n.id}>
                    <div className="between">
                      {n.title}
                      <small>{n.time}</small>
                    </div>
                    <small>{n.description}</small>
                  </div>
                ))}
              </PopoverContent>
            </Popover>
          </div>
        </header>
        <main>{children}</main>
      </div>
      {locked && (
        <form
          className="lockscreen"
          onSubmit={(e) => {
            e.preventDefault();
            if (new FormData(e.currentTarget).get("password") === prefs.lock) {
              setLocked(false);
              setError(false);
            } else setError(true);
          }}
        >
          <Mark />
          <b>瞬连 LinkPulse 已锁定</b>
          <div>
            <Input name="password" type="password" autoFocus placeholder="锁定密码" />
          </div>
          {error && <p className="error">密码不正确</p>}
          <Button variant="primary" type="submit">
            解锁
          </Button>
        </form>
      )}
    </div>
  );
}
