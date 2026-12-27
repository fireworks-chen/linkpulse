import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  BatteryFull,
  ChevronLeft,
  ChevronRight,
  CircleUserRound,
  Delete,
  Eye,
  Hand,
  Headset,
  Info,
  Keyboard,
  Monitor,
  MousePointer2,
  Power,
  Signal,
  Wifi,
} from "lucide-react";
import { Badge, Button, Input } from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import { DesktopScene } from "../DesktopScene";
import { formatId, OsTile, qualities, Segment, Status } from "../OsIcon";
import { ProgressSteps } from "./AssistConnectPages";
import type { AppNavActions, MockDevice, Quality } from "../types";

type Screen = "devices" | "assist" | "me" | "detail" | "connecting" | "session" | "keyboard";
const tabs = [
  ["devices", "我的设备", Monitor],
  ["assist", "远程协助", Headset],
  ["me", "我的", CircleUserRound],
] as const;

const DESIGN_PREVIEW_FALLBACK_DEVICES: MockDevice[] = [
  {
    id: "preview-mac-studio",
    name: "设计预览 · Mac 工作站",
    os: "macos",
    category: "computer",
    online: true,
    ip: "预览占位",
    deviceCode: "100 000 001",
    resolution: "3840 × 2160 · 120Hz",
    systemVersion: "macOS（设计预览）",
    lastSeen: "设计预览",
  },
  {
    id: "preview-win-pc",
    name: "设计预览 · Windows 主机",
    os: "windows",
    category: "computer",
    online: true,
    ip: "预览占位",
    deviceCode: "100 000 002",
    resolution: "2560 × 1440 · 120Hz",
    systemVersion: "Windows 11（设计预览）",
    lastSeen: "设计预览",
  },
];

function KeyboardView({ close }: { close: () => void }) {
  const [numbers, setNumbers] = useState(false);
  const [mods, setMods] = useState<string[]>([]);
  const [text, setText] = useState("");
  function press(key: string) {
    if (["Shift", "Ctrl", "⌘", "Alt"].includes(key)) {
      setMods(mods.includes(key) ? mods.filter((x) => x !== key) : [...mods, key]);
      return;
    }
    if (key === "⌫") setText(text.slice(0, -1));
    else if (key === "Esc") close();
    else if (key === "←" || key === "→" || mods.some((m) => m !== "Shift"))
      setText(text + "[" + [...mods, key].join("+") + "]");
    else setText(text + (key === "Tab" ? "    " : mods.includes("Shift") ? key.toUpperCase() : key));
    setMods([]);
  }
  return (
    <section className="ios-keys">
      <input value={text} onChange={(e) => setText(e.target.value)} placeholder="设计预览虚拟键盘输入" autoFocus />
      {[
        ["Esc", "Tab", "Ctrl", "Alt", "⌘", "Shift", "←", "→"],
        ...(numbers
          ? ["1234567890", "-/:;()$&@", "?!.,#%+⌫"]
          : ["qwertyuiop", "asdfghjkl", "zxcvbnm⌫"]
        ).map((s) => Array.from(s)),
      ].map((row, i) => (
        <div key={i}>
          {row.map((k) => (
            <button type="button" aria-pressed={mods.includes(k)} key={k} onClick={() => press(k)}>
              {k === "⌫" ? <Delete size={19} /> : mods.includes("Shift") ? k.toUpperCase() : k}
            </button>
          ))}
        </div>
      ))}
      <div>
        <button type="button" onClick={() => setNumbers(!numbers)}>
          {numbers ? "ABC" : "123"}
        </button>
        <button type="button" style={{ flex: 4 }} onClick={() => press(" ")}>
          空格
        </button>
        <button type="button" onClick={close}>
          完成
        </button>
      </div>
    </section>
  );
}

export default function MobilePreviewPage({ nav }: { nav: AppNavActions }) {
  const stage = useRef<HTMLDivElement>(null);
  const previewDevices =
    nav.devices.filter((d) => d.category === "computer").length > 0
      ? nav.devices.filter((d) => d.category === "computer")
      : DESIGN_PREVIEW_FALLBACK_DEVICES;

  const [scale, setScale] = useState(0.68);
  const [screen, setScreen] = useState<Screen>("devices");
  const [origin, setOrigin] = useState<Screen>("detail");
  const [device, setDevice] = useState<MockDevice>(previewDevices[0]);
  const [quality, setQuality] = useState<Quality>("均衡");
  const [touch, setTouch] = useState("直接点击");
  const [watch, setWatch] = useState(false);
  const [partner, setPartner] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [display, setDisplay] = useState(1);
  const [cursor, setCursor] = useState({ x: 48, y: 45 });

  const wide = screen === "keyboard" || screen === "session";
  const width = wide ? 844 : 390;
  const height = wide ? 390 : 844;

  useEffect(() => {
    const el = stage.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([{ contentRect: r }]) =>
      setScale(Math.min(0.95, Math.max(0.35, Math.min((r.width - 34) / (width + 24), (r.height - 92) / (height + 24)))))
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [width, height]);

  const go = (next: Screen) => {
    setError("");
    setScreen(next);
  };

  function beginPreview(d: MockDevice, view = false) {
    setDevice(d);
    setWatch(view);
    setDisplay(1);
    setOrigin(screen);
    go("connecting");
  }

  const prefs = (
    <div className="grouped">
      <div className="between">
        画质
        <Segment items={qualities} value={quality} onChange={setQuality} />
      </div>
      <div className="between">
        触控方式
        <Segment items={["直接点击", "触摸板"]} value={touch} onChange={setTouch} />
      </div>
    </div>
  );

  return (
    <div className="h-full flex flex-col">
      {/* Explicit banner clarifying this page is a UI design preview only */}
      <div
        role="note"
        className="px-5 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 shrink-0"
        style={{ borderColor: "var(--line)", background: "var(--paper)" }}
      >
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <Badge variant="warning">移动端设计预览</Badge>
          <Info size={14} className="meta shrink-0" />
          <span className="meta">
            此页面仅用于展示移动端交互设计预览，不会发起真实网络连接或修改生产会话状态；真实桌面远控请返回「我的设备」。
          </span>
        </div>
        <Button
          size="sm"
          variant="secondary"
          onClick={() => nav.navigate({ kind: "all-devices" })}
        >
          <ArrowLeft size={13} />
          返回我的设备
        </Button>
      </div>

      <div className="phone-stage flex-1" ref={stage}>
        <motion.div
          className={wide ? "phone landscape" : "phone"}
          style={{ width, height }}
          animate={{ scale }}
          initial={false}
          transition={{ duration: 0.15 }}
        >
          <div className="island" />
          <div className="home-indicator" />
          {!wide ? (
            <>
              <div className="ios-status">
                <b>9:41</b>
                <Signal className="ml-auto" size={17} />
                <Wifi size={18} />
                <BatteryFull size={23} />
              </div>
              <div className="ios-body">
                {screen === "devices" && (
                  <>
                    <div className="between">
                      <h1>我的设备</h1>
                      <Badge variant="warning">设计预览</Badge>
                    </div>
                    <h2>电脑（预览列表）</h2>
                    <div className="grouped">
                      {previewDevices.map((d) => (
                        <button
                          type="button"
                          className="ios-row"
                          key={d.id}
                          onClick={() => {
                            setDevice(d);
                            go("detail");
                          }}
                        >
                          <OsTile os={d.os} online={d.online} />
                          <span className="row-label">
                            <b>{d.name}</b>
                            <Status online={d.online} label="预览样本" />
                          </span>
                          <ChevronRight size={18} />
                        </button>
                      ))}
                    </div>
                  </>
                )}
                {screen === "detail" && (
                  <>
                    <button type="button" className="link" onClick={() => go("devices")}>
                      <ChevronLeft />
                      我的设备
                    </button>
                    <h1 className="truncate">{device.name}</h1>
                    <div className="ios-screen">
                      <DesktopScene os={device.os} />
                    </div>
                    <div className="between">
                      <Status online={device.online} label="设计预览" />
                      <small>{device.systemVersion}</small>
                    </div>
                    <Button fullWidth variant="primary" onClick={() => beginPreview(device)}>
                      预览控制界面
                    </Button>
                    <Button fullWidth variant="secondary" onClick={() => beginPreview(device, true)}>
                      <Eye size={16} />
                      预览观看界面
                    </Button>
                    <h2>连接设置（预览）</h2>
                    {prefs}
                  </>
                )}
                {screen === "assist" && (
                  <>
                    <h1>远程协助（预览）</h1>
                    <form
                      className="form"
                      onSubmit={(e) => {
                        e.preventDefault();
                        if (partner.replace(/\D/g, "").length === 9 && code.trim().length >= 6) {
                          beginPreview(device);
                        }
                      }}
                    >
                      <Input
                        placeholder="示例 9 位设备 ID"
                        inputMode="numeric"
                        value={partner}
                        onChange={(e) => {
                          setPartner(formatId(e.target.value));
                          setError("");
                        }}
                      />
                      <Input
                        placeholder="示例 6 位临时验证码（仅设计预览）"
                        value={code}
                        onChange={(e) => {
                          setCode(e.target.value.trim().toUpperCase().slice(0, 6));
                          setError("");
                        }}
                      />
                      <Button
                        type="submit"
                        variant="primary"
                        disabled={partner.replace(/\D/g, "").length !== 9 || code.length < 6}
                      >
                        预览连接交互
                      </Button>
                    </form>
                  </>
                )}
                {screen === "me" && (
                  <>
                    <h1>我的（预览）</h1>
                    <div className="ios-row">
                      <CircleUserRound />
                      {nav.account || "瞬连 LinkPulse（设计预览）"}
                    </div>
                    <h2>连接设置</h2>
                    {prefs}
                  </>
                )}
                {screen === "connecting" && (
                  <div className="ios-connect">
                    <OsTile size="lg" os={device.os} />
                    <h2>{watch ? "设计预览 · 仅观看" : "设计预览 · 连接阶段"}</h2>
                    <span>{device.name}</span>
                    <ProgressSteps
                      step={2}
                      steps={["交互预览：查找设备", "交互预览：建立加密通道", "交互预览：进入横屏控制"]}
                    />
                    <Button variant="primary" onClick={() => go("session")}>
                      查看横屏会话原型
                    </Button>
                    <button type="button" className="link" onClick={() => go(origin)}>
                      返回
                    </button>
                  </div>
                )}
                {error && (
                  <p role="alert" className="error">
                    {error}
                  </p>
                )}
              </div>
              {tabs.some(([id]) => screen === id) && (
                <div className="tabbar">
                  {tabs.map(([id, name, Icon]) => (
                    <button type="button" key={id} aria-pressed={screen === id} onClick={() => go(id)}>
                      <Icon />
                      {name}
                    </button>
                  ))}
                </div>
              )}
            </>
          ) : (
            <>
              <div
                className="absolute inset-0"
                onPointerMove={(e) => {
                  if (!watch && touch === "触摸板" && e.buttons === 1)
                    setCursor((p) => ({
                      x: Math.min(99, Math.max(0, p.x + e.movementX / 6)),
                      y: Math.min(96, Math.max(0, p.y + e.movementY / 3)),
                    }));
                }}
                onClick={(e) => {
                  if (watch || touch === "触摸板") return;
                  const r = e.currentTarget.getBoundingClientRect();
                  setCursor({
                    x: ((e.clientX - r.x) * 100) / r.width,
                    y: ((e.clientY - r.y) * 100) / r.height,
                  });
                }}
              >
                <DesktopScene os={device.os} session interactive={!watch} display={display} />
                {!watch && (
                  <MousePointer2
                    className="absolute pointer-events-none text-white"
                    size={18}
                    fill="#1d1d1f"
                    style={{ left: cursor.x + "%", top: cursor.y + "%" }}
                  />
                )}
              </div>
              <div className="ios-toolbar glass">
                <button type="button" onClick={() => setTouch(touch === "触摸板" ? "直接点击" : "触摸板")}>
                  <Hand />
                  {touch}
                </button>
                <button type="button" onClick={() => setDisplay(3 - display)}>
                  <Monitor />
                  屏幕 {display}
                </button>
                <button
                  type="button"
                  onClick={() => setQuality(qualities[(qualities.indexOf(quality) + 1) % 3])}
                >
                  {quality}
                </button>
                <button
                  type="button"
                  disabled={watch}
                  onClick={() => go(screen === "keyboard" ? "session" : "keyboard")}
                >
                  <Keyboard />
                  {watch ? "仅观看" : "键盘"}
                </button>
                <button type="button" onClick={() => go(origin)}>
                  <Power />
                  退出预览
                </button>
              </div>
              {screen === "keyboard" && <KeyboardView close={() => go("session")} />}
            </>
          )}
        </motion.div>
      </div>
    </div>
  );
}
