import { useEffect, useRef, useState } from "react";
import {
  Button,
  Input,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Switch,
  useToast,
} from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  ArrowLeft,
  ChevronDown,
  ChevronUp,
  Eye,
  FolderSync,
  Maximize,
  Monitor,
  MoreHorizontal,
  MousePointer2,
  Network,
  Pencil,
  PictureInPicture2,
  Power,
  Shield,
  SlidersHorizontal,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import { DesktopScene } from "../DesktopScene";
import { CopyButton, IconButton, Mark, qualities, Segment, Sheet, Status } from "../OsIcon";
import type { AppNavActions, MockDevice, MockPortRule } from "../types";

type Props = { device: MockDevice; nav: AppNavActions };

function Ink() {
  const ref = useRef<HTMLCanvasElement>(null);
  const [color, setColor] = useState("#ff544d");
  useEffect(() => {
    const canvas = ref.current!;
    canvas.width = canvas.clientWidth;
    canvas.height = canvas.clientHeight;
  }, []);
  return (
    <>
      <canvas
        className="absolute inset-0 w-full h-full cursor-crosshair"
        ref={ref}
        onPointerDown={(e) => {
          const ctx = e.currentTarget.getContext("2d")!;
          ctx.strokeStyle = color;
          ctx.lineWidth = 3;
          ctx.lineCap = "round";
          ctx.beginPath();
          ctx.moveTo(e.nativeEvent.offsetX, e.nativeEvent.offsetY);
        }}
        onPointerMove={(e) => {
          if (e.buttons !== 1) return;
          const ctx = e.currentTarget.getContext("2d")!;
          ctx.lineTo(e.nativeEvent.offsetX, e.nativeEvent.offsetY);
          ctx.stroke();
        }}
      />
      <div className="ink-controls glass">
        {["#ff544d", "#28d1fb", "#ffe232"].map((c) => (
          <button
            key={c}
            style={{ background: c }}
            aria-pressed={color === c}
            onClick={() => setColor(c)}
          />
        ))}
        <button onClick={() => ref.current!.getContext("2d")!.clearRect(0, 0, innerWidth, innerHeight)}>
          清除
        </button>
      </div>
    </>
  );
}

export function RemoteSessionPage({ device: d, nav, viewOnly }: Props & { viewOnly?: boolean }) {
  const r = nav.route;
  const [watch, setWatch] = useState(!!viewOnly);
  const [toolbar, setToolbar] = useState(true);
  const [ball, setBall] = useState(true);
  const [stats, setStats] = useState(true);
  const [muted, setMuted] = useState(false);
  const [privacy, setPrivacy] = useState(false);
  const [mini, setMini] = useState(false);
  const [ink, setInk] = useState(false);
  const [locked, setLocked] = useState(false);
  const [fps, setFps] = useState("60");
  const [screen, setScreen] = useState(d.virtual ? 2 : 1);
  const { showToast } = useToast();
  const quality = d.quality ?? "均衡";
  function leave() {
    if (document.fullscreenElement) void document.exitFullscreen();
    nav.navigate((r.kind === "session" && r.source) || { kind: "device", deviceId: d.id });
  }
  function tool(kind: "port-forwarding" | "file-transfer") {
    if (r.kind === "session") nav.navigate({ kind, deviceId: d.id, source: { ...r, viewOnly: watch } });
  }
  async function fullscreen() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await document.documentElement.requestFullscreen();
    } catch {
      showToast("当前窗口不支持全屏", { type: "warning" });
    }
  }
  const commands: Record<string, () => void> = {
    "mouse-lock": () => setLocked(!locked),
    "privacy-off": () => setPrivacy(false),
    "prev-screen": () => setScreen(3 - screen),
    "next-screen": () => setScreen(3 - screen),
    fullscreen,
    "floating-ball": () => setBall(!ball),
    "mini-window": () => setMini(!mini),
    "view-control": () => setWatch(!watch),
    toolbar: () => setToolbar(!toolbar),
    annotation: () => setInk(!ink),
    cad: () => showToast("已发送 Ctrl + Alt + Delete", { type: "info" }),
  };
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setInk(false);
        setMini(false);
        setLocked(false);
        setToolbar(true);
        return;
      }
      const combo = [
        e.ctrlKey && "Ctrl",
        e.altKey && "Alt",
        e.shiftKey && "Shift",
        e.metaKey && "Meta",
        e.key.replace("ArrowLeft", "←").replace("ArrowRight", "→"),
      ]
        .filter(Boolean)
        .join("+")
        .toLowerCase();
      const matches = (s: { keys: string[] }) => s.keys.join("+").toLowerCase() === combo;
      if (nav.prefs.localKeys.some(matches)) return;
      const item = nav.prefs.shortcuts.find(matches);
      if (watch && (item?.id === "cad" || item?.id === "mouse-lock")) return;
      if (item && !e.repeat) {
        e.preventDefault();
        commands[item.id]?.();
      }
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  const extra = (
    <div className="session-menu">
      <button onClick={() => setToolbar(!toolbar)}>
        {toolbar ? <ChevronUp /> : <ChevronDown />}
        {toolbar ? "收起" : "展开"}工具栏
      </button>
      <button onClick={() => setScreen(3 - screen)}>
        <Monitor />
        切换显示器　{screen}
      </button>
      <button onClick={() => setWatch(!watch)}>
        <Eye />
        {watch ? "切换为控制" : "仅观看"}
      </button>
      <button onClick={() => setMini(!mini)}>
        <PictureInPicture2 />
        {mini ? "还原" : "小窗"}
      </button>
      <button onClick={() => setLocked(!locked)} disabled={watch}>
        <MousePointer2 />
        {locked ? "解除鼠标锁定" : "锁定鼠标"}
      </button>
      <button onClick={() => setPrivacy(!privacy)}>
        <Shield />
        {privacy ? "关闭" : "开启"}隐私屏
      </button>
      <button onClick={() => tool("file-transfer")}>
        <FolderSync />
        文件传输
      </button>
      <button onClick={() => tool("port-forwarding")}>
        <Network />
        端口映射
      </button>
      {d.os === "windows" && (
        <button disabled={watch} onClick={commands.cad}>
          Ctrl + Alt + Delete
        </button>
      )}
      <button className="error" onClick={leave}>
        <Power />
        断开连接
      </button>
    </div>
  );
  return (
    <motion.div className="session" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
      <div className={mini ? "monitor-window reduced" : "monitor-window"}>
        <DesktopScene os={d.os} interactive={!watch} session display={screen} />
      </div>
      {ink && <Ink />}
      <div className="session-drag" data-tauri-drag-region="" />
      <div className="session-back glass">
        <button onClick={leave} title="断开并返回">
          <ArrowLeft size={15} />
          <b className="truncate">{d.name}</b>
        </button>
        <span>
          {watch ? "仅观看" : "控制中"} · {screen === 2 && d.virtual ? "虚拟屏" : "屏幕 " + screen}
        </span>
      </div>
      <div className="controls glass">
        {toolbar && (
          <>
            <Popover>
              <PopoverTrigger asChild>
                <button className="quality-btn">
                  <SlidersHorizontal size={16} />
                  {quality}
                  <ChevronDown size={13} />
                </button>
              </PopoverTrigger>
              <PopoverContent glass className="p-4">
                <div className="form">
                  <b>画面质量</b>
                  <Segment
                    value={quality}
                    items={qualities}
                    onChange={(quality) => nav.updateDevice(d.id, { quality })}
                  />
                  <b>帧率上限</b>
                  <Segment value={fps} items={["60", "120", "144"]} onChange={setFps} />
                  <div className="between">
                    显示网络状态
                    <Switch checked={stats} onChange={setStats} />
                  </div>
                </div>
              </PopoverContent>
            </Popover>
            <IconButton
              icon={muted ? VolumeX : Volume2}
              title={muted ? "恢复声音" : "静音"}
              active={muted}
              onClick={() => setMuted(!muted)}
            />
            <IconButton icon={Eye} title="观看模式" active={watch} onClick={() => setWatch(!watch)} />
            <IconButton icon={Pencil} title="批注" active={ink} onClick={() => setInk(!ink)} />
            <IconButton icon={Maximize} title="切换全屏" onClick={fullscreen} />
            <Popover>
              <PopoverTrigger asChild>
                <button title="更多控制">
                  <MoreHorizontal size={18} />
                </button>
              </PopoverTrigger>
              <PopoverContent glass className="w-48 p-1">
                {extra}
              </PopoverContent>
            </Popover>
            <button onClick={leave} title="断开连接" className="hang">
              <Power size={16} />
            </button>
          </>
        )}
        <IconButton
          icon={toolbar ? ChevronUp : ChevronDown}
          title={toolbar ? "收起工具栏" : "展开工具栏"}
          onClick={() => setToolbar(!toolbar)}
        />
      </div>
      {(privacy || stats || locked || mini) && (
        <div className="session-state glass">
          {stats && (
            <span>
              6 ms　{fps} FPS　{quality}
            </span>
          )}
          {privacy && "隐私屏已开启"}
          {locked && "鼠标已锁定"}
          {mini && <button onClick={() => setMini(false)}>还原窗口</button>}
        </div>
      )}
      {ball && (
        <div className="ball">
          <Popover>
            <PopoverTrigger asChild>
              <button title="快捷控制">
                <Mark />
              </button>
            </PopoverTrigger>
            <PopoverContent glass align="end" side="left" className="w-48 p-1">
              {extra}
            </PopoverContent>
          </Popover>
        </div>
      )}
    </motion.div>
  );
}

export function PortForwardingPage({ device, nav }: Props) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [remove, setRemove] = useState<MockPortRule>();
  const list = nav.rules[device.id] ?? [];
  const save = (rules: MockPortRule[]) => nav.setRules(device.id, rules);
  return (
    <div className="page tools">
      <div className="between mb-4">
        <Status
          online
          label={"已连接　" + device.ip + "　·　" + list.filter((r) => r.enabled).length + " 条运行中"}
        />
        <Button
          size="sm"
          variant="primary"
          onClick={() => {
            setOpen(true);
            setError("");
          }}
        >
          添加映射
        </Button>
      </div>
      <div className="grouped overflow-x-auto">
        <table className="port-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>本地端口</th>
              <th>目标地址</th>
              <th>目标端口</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.id}>
                <td>{r.name}</td>
                <td className="mono">{r.localPort}</td>
                <td className="mono">{r.targetHost}</td>
                <td className="mono">{r.targetPort}</td>
                <td>
                  <Status online={r.enabled} label={r.enabled ? "运行中" : "已停止"} />
                </td>
                <td>
                  <div className="flex gap-1 items-center">
                    <Switch
                      checked={r.enabled}
                      aria-label={r.name}
                      onChange={(enabled) =>
                        save(
                          list.map((x) =>
                            x === r ? { ...r, enabled, status: enabled ? "active" : "stopped" } : x,
                          ),
                        )
                      }
                    />
                    <CopyButton title="复制本地地址" text={"127.0.0.1:" + r.localPort} />
                    <IconButton title="删除规则" icon={X} onClick={() => setRemove(r)} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!list.length && <p className="empty">暂无映射规则</p>}
      </div>
      <Sheet title="添加端口映射" open={open} close={() => setOpen(false)}>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            const name = String(data.get("name")).trim(),
              targetHost = String(data.get("host")).trim();
            const localPort = Number(data.get("localPort")),
              targetPort = Number(data.get("targetPort"));
            if (!name || !targetHost || /\s/.test(targetHost)) return setError("请检查名称与地址");
            if (list.some((x) => x.localPort === localPort)) return setError("本地端口已占用");
            save([
              ...list,
              {
                id: crypto.randomUUID(),
                name,
                localPort,
                targetHost,
                targetPort,
                enabled: true,
                status: "active",
              },
            ]);
            setOpen(false);
          }}
        >
          <label>
            名称
            <Input required autoFocus name="name" maxLength={30} />
          </label>
          <label>
            目标地址
            <Input required name="host" defaultValue="127.0.0.1" maxLength={100} />
          </label>
          <div className="flex gap-3">
            {["localPort", "targetPort"].map((name, i) => (
              <label key={name}>
                {i ? "目标端口" : "本地端口"}
                <Input required name={name} type="number" min={1} max={65535} />
              </label>
            ))}
          </div>
          {error && <p className="error">{error}</p>}
          <Button type="submit" variant="primary">
            添加并启用
          </Button>
        </form>
      </Sheet>
      <Sheet title="删除映射规则" open={!!remove} close={() => setRemove(undefined)}>
        <div className="form">
          <p>确认删除「{remove?.name}」？</p>
          <Button
            variant="destructive"
            onClick={() => {
              save(list.filter((x) => x !== remove));
              setRemove(undefined);
            }}
          >
            删除
          </Button>
        </div>
      </Sheet>
    </div>
  );
}

export function TerminalPage({ device }: Props) {
  const [lines, setLines] = useState<string[]>([]);
  const [cmd, setCmd] = useState("");
  const prompt = device.os === "windows" ? "PS C:\\> " : "~ % ";
  const results: Record<string, string> = {
    help: "hostname   pwd   ls   clear",
    hostname: device.name,
    pwd: device.os === "windows" ? "C:\\" : "/Users/studio",
    ls: "Desktop   Documents   Downloads   Pictures",
  };
  return (
    <div className="terminal mono" onClick={(e) => e.currentTarget.querySelector("input")?.focus()}>
      <p>
        {device.name} · {device.systemVersion}
      </p>
      {lines.map((l, i) => (
        <p key={i}>{l}</p>
      ))}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const key = cmd.trim();
          setLines(
            key === "clear"
              ? []
              : [
                  ...lines,
                  prompt + cmd,
                  Object.hasOwn(results, key) ? results[key] : "命令不可用。输入 help 查看可用命令。",
                ],
          );
          setCmd("");
          requestAnimationFrame(() =>
            document.querySelector(".terminal input")?.scrollIntoView({ block: "nearest" }),
          );
        }}
      >
        {prompt}
        <input value={cmd} onChange={(e) => setCmd(e.target.value)} autoFocus spellCheck={false} />
      </form>
    </div>
  );
}
