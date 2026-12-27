import { useEffect, useRef, useState } from "react";
import {
  BatteryFull,
  ChevronLeft,
  ChevronRight,
  CircleUserRound,
  Delete,
  Eye,
  Hand,
  Headset,
  Keyboard,
  Monitor,
  MousePointer2,
  Power,
  Signal,
  Wifi,
} from "lucide-react";
import { Button, Input } from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import { DesktopScene } from "../DesktopScene";
import { formatId, OsTile, qualities, Segment, Status } from "../OsIcon";
import { PARTNER_CODE, ProgressSteps } from "./AssistConnectPages";
import type { AppNavActions, MockDevice, Quality } from "../types";

type Screen = "devices" | "assist" | "me" | "detail" | "connecting" | "session" | "keyboard";
const tabs = [
  ["devices", "我的设备", Monitor],
  ["assist", "远程协助", Headset],
  ["me", "我的", CircleUserRound],
] as const;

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
      <input value={text} onChange={(e) => setText(e.target.value)} placeholder="输入文本" autoFocus />
      {[
        ["Esc", "Tab", "Ctrl", "Alt", "⌘", "Shift", "←", "→"],
        ...(numbers
          ? ["1234567890", "-/:;()$&@", "?!.,#%+⌫"]
          : ["qwertyuiop", "asdfghjkl", "zxcvbnm⌫"]
        ).map((s) => Array.from(s)),
      ].map((row, i) => (
        <div key={i}>
          {row.map((k) => (
            <button aria-pressed={mods.includes(k)} key={k} onClick={() => press(k)}>
              {k === "⌫" ? <Delete size={19} /> : mods.includes("Shift") ? k.toUpperCase() : k}
            </button>
          ))}
        </div>
      ))}
      <div>
        <button onClick={() => setNumbers(!numbers)}>{numbers ? "ABC" : "123"}</button>
        <button style={{ flex: 4 }} onClick={() => press(" ")}>
          空格
        </button>
        <button onClick={close}>完成</button>
      </div>
    </section>
  );
}

export default function MobilePreviewPage({ nav }: { nav: AppNavActions }) {
  const stage = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(0.72);
  const [screen, setScreen] = useState<Screen>("devices");
  const [origin, setOrigin] = useState<Screen>("detail");
  const [device, setDevice] = useState(nav.devices[0]);
  const [quality, setQuality] = useState<Quality>("均衡");
  const [touch, setTouch] = useState("直接点击");
  const [step, setStep] = useState(0);
  const [watch, setWatch] = useState(false);
  const [partner, setPartner] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [display, setDisplay] = useState(1);
  const [cursor, setCursor] = useState({ x: 48, y: 45 });
  const wide = screen === "keyboard" || screen === "session";
  const width = wide ? 844 : 390,
    height = wide ? 390 : 844;
  useEffect(() => {
    const observer = new ResizeObserver(([{ contentRect: r }]) =>
      setScale(Math.min(1, (r.width - 34) / (width + 24), (r.height - 34) / (height + 24))),
    );
    observer.observe(stage.current!);
    return () => observer.disconnect();
  }, [width, height]);
  useEffect(() => {
    if (screen !== "connecting") return;
    const timers = [350, 920, 1540, 1950].map((ms, i) =>
      window.setTimeout(() => (i === 3 ? setScreen("session") : setStep(i + 1)), ms),
    );
    return () => timers.forEach((t) => window.clearTimeout(t));
  }, [screen]);
  const go = (next: Screen) => {
    setError("");
    setScreen(next);
  };
  function begin(d: MockDevice, view = false) {
    if (!d.online) return setError("设备已离线");
    if (d.category === "mobile") return setError("请输入电脑的设备 ID");
    if (
      d.isLocal &&
      (!nav.prefs.allowRemote ||
        (screen === "detail" ? !nav.prefs.allowAccount : !nav.prefs.allowAssist))
    )
      return setError("本机未允许远程访问");
    if (screen === "assist") {
      const p = nav.prefs;
      if (d.isLocal && p.verification === "手动确认") return setError("此设备需要手动确认");
      if (
        code !== (d.isLocal ? (p.verification === "固定验证码" ? p.customCode : p.code) : PARTNER_CODE)
      )
        return setError("验证码不正确，请重试");
    }
    setDevice(d);
    setWatch(view);
    setStep(0);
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
    <div className="phone-stage" ref={stage}>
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
                  <h1>我的设备</h1>
                  <h2>电脑</h2>
                  <div className="grouped">
                    {nav.devices
                      .filter((d) => d.category === "computer")
                      .map((d) => (
                        <button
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
                            <Status online={d.online} />
                          </span>
                          <ChevronRight size={18} />
                        </button>
                      ))}
                  </div>
                </>
              )}
              {screen === "detail" && (
                <>
                  <button className="link" onClick={() => go("devices")}>
                    <ChevronLeft />
                    我的设备
                  </button>
                  <h1 className="truncate">{device.name}</h1>
                  <div className="ios-screen">
                    <DesktopScene os={device.os} />
                  </div>
                  <div className="between">
                    <Status online={device.online} />
                    <small>{device.systemVersion}</small>
                  </div>
                  <Button fullWidth variant="primary" onClick={() => begin(device)}>
                    进入桌面
                  </Button>
                  <Button fullWidth variant="secondary" onClick={() => begin(device, true)}>
                    <Eye size={16} />
                    观看模式
                  </Button>
                  <h2>连接设置</h2>
                  {prefs}
                </>
              )}
              {screen === "assist" && (
                <>
                  <h1>远程协助</h1>
                  <form
                    className="form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (partner.length === 11) begin(nav.target(partner));
                    }}
                  >
                    <Input
                      placeholder="伙伴的 9 位设备 ID"
                      inputMode="numeric"
                      value={partner}
                      onChange={(e) => {
                        setPartner(formatId(e.target.value));
                        setError("");
                      }}
                    />
                    <Input
                      placeholder="6 位验证码"
                      value={code}
                      onChange={(e) => {
                        setCode(e.target.value.trim().toUpperCase().slice(0, 6));
                        setError("");
                      }}
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={partner.length !== 11 || code.length !== 6}
                    >
                      连接
                    </Button>
                  </form>
                  <h2>最近连接</h2>
                  <div className="grouped">
                    {nav.recentAssistIds.slice(0, 3).map((id) => (
                      <button
                        className="ios-row"
                        key={id}
                        onClick={() => {
                          setPartner(id);
                          setCode("");
                          setError("");
                        }}
                      >
                        <span className="truncate flex-1">{nav.target(id).name}</span>
                        <small>{id}</small>
                      </button>
                    ))}
                  </div>
                </>
              )}
              {screen === "me" && (
                <>
                  <h1>我的</h1>
                  <div className="ios-row">
                    <CircleUserRound />
                    {nav.account || "瞬连 LinkPulse"}
                  </div>
                  <h2>连接设置</h2>
                  {prefs}
                </>
              )}
              {screen === "connecting" && (
                <div className="ios-connect">
                  <OsTile size="lg" os={device.os} />
                  <h2>{watch ? "正在连接 · 仅观看" : "正在连接"}</h2>
                  <span>{device.name}</span>
                  <ProgressSteps step={step} />
                  <button className="link" onClick={() => go(origin)}>
                    取消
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
                  <button key={id} aria-pressed={screen === id} onClick={() => go(id)}>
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
              <button onClick={() => setTouch(touch === "触摸板" ? "直接点击" : "触摸板")}>
                <Hand />
                {touch}
              </button>
              <button onClick={() => setDisplay(3 - display)}>
                <Monitor />
                屏幕 {display}
              </button>
              <button onClick={() => setQuality(qualities[(qualities.indexOf(quality) + 1) % 3])}>
                {quality}
              </button>
              <button
                disabled={watch}
                onClick={() => go(screen === "keyboard" ? "session" : "keyboard")}
              >
                <Keyboard />
                {watch ? "仅观看" : "键盘"}
              </button>
              <button onClick={() => go(origin)}>
                <Power />
                断开
              </button>
            </div>
            {screen === "keyboard" && <KeyboardView close={() => go("session")} />}
          </>
        )}
      </motion.div>
    </div>
  );
}
