import { useEffect, useState } from "react";
import {
  Button,
  Card,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Input,
  Switch,
  useToast,
} from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  AppWindow,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  CodeXml,
  Eye,
  FolderSync,
  Globe,
  Info,
  Monitor,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Power,
  Settings,
  ShieldCheck,
  StarOff,
  Terminal,
  X,
} from "lucide-react";
import { DesktopScene } from "../DesktopScene";
import { CopyButton, formatId, IconButton, OsTile, qualities, Segment, Sheet, Status } from "../OsIcon";
import type { AppNavActions, MockDevice, MockOs } from "../types";

type Props = { nav: AppNavActions; device: MockDevice };

function DeviceInfo({ device: d }: { device: MockDevice }) {
  return (
    <div className="grouped">
      <div className="between">
        设备 ID{" "}
        <span className="mono inline-flex items-center">
          {d.deviceCode}
          <CopyButton text={d.deviceCode} />
        </span>
      </div>
      <div className="between">
        系统版本 <span>{d.systemVersion}</span>
      </div>
      <div className="between">
        显示器 <span>{d.resolution}</span>
      </div>
      <div className="between">
        局域网 IP <span className="mono">{d.ip}</span>
      </div>
    </div>
  );
}

const initialApps = [
  { name: "Visual Studio Code", path: "Code.exe" },
  { name: "Chrome", path: "chrome.exe" },
  { name: "终端", path: "wt.exe" },
];
function QuickLaunch({ device, nav }: Props) {
  const apps: NonNullable<MockDevice["apps"]> = device.apps ?? initialApps;
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const update = (apps: MockDevice["apps"]) => nav.updateDevice(device.id, { apps });
  function close() {
    setOpen(false);
    setPath("");
    setName("");
  }
  return (
    <section>
      <div className="section-line">
        <h2>快速启动</h2>
        <small>上线后启动所选应用</small>
      </div>
      <div className="app-grid">
        {apps.map((a, i) => {
          const Icon =
            a.path === "Code.exe"
              ? CodeXml
              : a.path === "chrome.exe"
                ? Globe
                : a.path === "wt.exe"
                  ? Terminal
                  : AppWindow;
          return (
            <Card className="quick" key={a.name}>
              <button
                title={a.path}
                aria-pressed={!!a.queued}
                onClick={() => update(apps.map((b) => (b === a ? { ...a, queued: !a.queued } : b)))}
              >
                <Icon size={22} />
                <span className="truncate">
                  {a.queued ? "已预约 · " : ""}
                  {a.name}
                </span>
              </button>
              <button title="移除" onClick={() => update(apps.filter((_, j) => i !== j))}>
                <X size={13} />
              </button>
            </Card>
          );
        })}
        <button className="add-quick" onClick={() => setOpen(true)}>
          <Plus size={17} />
          添加应用
        </button>
      </div>
      <Sheet title="添加快速启动应用" open={open} close={close}>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            update([...apps, { name: name.trim(), path: path.trim() }]);
            close();
          }}
        >
          <label>
            应用名称
            <Input value={name} autoFocus maxLength={26} onChange={(e) => setName(e.target.value)} />
          </label>
          <label>
            启动路径
            <Input value={path} placeholder="应用程序路径" onChange={(e) => setPath(e.target.value)} />
          </label>
          <Button
            type="submit"
            variant="primary"
            disabled={!name.trim() || !path.trim() || apps.some((a) => a.name === name.trim())}
          >
            添加
          </Button>
        </form>
      </Sheet>
    </section>
  );
}

export function DeviceDetailPage({ device: d, nav }: Props) {
  const [sheet, setSheet] = useState<"info" | "edit" | null>(null);
  const [name, setName] = useState(d.name);
  const [waking, setWaking] = useState(false);
  const { showToast } = useToast();
  useEffect(() => {
    if (!waking) return;
    const timer = window.setTimeout(() => {
      setWaking(false);
      showToast("唤醒请求已发出，等待设备上线。", { type: "info" });
    }, 1700);
    return () => clearTimeout(timer);
  }, [waking, showToast]);
  const edit = () => {
    setName(d.name);
    setSheet("edit");
  };
  const tool = (kind: "file-transfer" | "port-forwarding" | "terminal") =>
    nav.navigate({ kind, deviceId: d.id });
  return (
    <div className="page detail">
      <div className="device-heading">
        <OsTile size="lg" os={d.os} online={d.online} />
        <div className="min-w-0">
          <div className="flex items-center gap-3">
            <h1 className="truncate" title={d.name}>
              {d.name}
            </h1>
            <Status online={d.online} label={d.isLocal ? "本机" : undefined} />
          </div>
          <p>
            {d.systemVersion}　·　{d.resolution}
          </p>
        </div>
        <div className="ml-auto flex items-center shrink-0 gap-1">
          <span className="meta">设备 ID</span>
          <span className="mono">{d.deviceCode}</span>
          <CopyButton text={d.deviceCode} />
          <IconButton icon={Pencil} title="编辑设备备注" onClick={edit} />
        </div>
      </div>
      <Card className="screen-card">
        <div className={d.online ? "screen" : "screen asleep"}>
          <DesktopScene os={d.os} />
          {d.online ? (
            <motion.button
              className="enter"
              whileTap={{ scale: 0.96 }}
              whileHover={{ scale: 1.035 }}
              onClick={() =>
                d.isLocal ? nav.navigate({ kind: "start-assist" }) : nav.startConnectDevice(d)
              }
            >
              <Monitor size={18} />
              {d.isLocal ? "开始协助" : "进入桌面"}
              <ArrowRight size={16} />
            </motion.button>
          ) : (
            <div className="wake">
              <b>设备离线</b>
              <span>上次在线　{d.lastSeen}</span>
              <Button
                variant="primary"
                loading={waking}
                loadingText="正在唤醒…"
                onClick={() => setWaking(true)}
              >
                <Power size={16} />
                局域网唤醒开机
              </Button>
              <button onClick={() => nav.startConnectDevice(d)}>
                尝试连接 <ChevronRight size={14} />
              </button>
            </div>
          )}
        </div>
        {d.online && !d.isLocal && (
          <div className="action-strip">
            <button onClick={() => tool("file-transfer")}>
              <FolderSync />
              文件传输
            </button>
            <button onClick={() => nav.startConnectDevice(d, { viewOnly: true })}>
              <Eye />
              观看模式
            </button>
            <button onClick={() => tool("terminal")}>
              <Terminal />
              终端
            </button>
            <button onClick={() => tool("port-forwarding")}>
              <Network />
              端口映射
            </button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button>
                  <MoreHorizontal />
                  更多
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent glass align="end">
                <DropdownMenuItem onSelect={edit}>
                  <Pencil size={15} />
                  编辑备注
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => setSheet("info")}>
                  <Info size={15} />
                  设备信息
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => nav.navigate({ kind: "settings" })}>
                  <Settings size={15} />
                  偏好设置
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        )}
      </Card>
      {!d.online ? (
        <QuickLaunch nav={nav} device={d} />
      ) : d.isLocal ? (
        <div className="between pref-line">
          <span>
            <ShieldCheck />
            本机允许被远程
          </span>
          <Switch
            checked={nav.prefs.allowRemote}
            onChange={(allowRemote) => nav.configure({ allowRemote })}
          />
        </div>
      ) : (
        <div className="pref-line">
          <span>
            画质预设
            <Segment
              items={qualities}
              value={d.quality ?? "均衡"}
              onChange={(quality) => nav.updateDevice(d.id, { quality })}
            />
          </span>
          <span>
            虚拟屏
            <Switch
              aria-label="虚拟屏"
              checked={!!d.virtual}
              onChange={(virtual) => nav.updateDevice(d.id, { virtual })}
            />
          </span>
          <button className="link" onClick={() => setSheet("info")}>
            设备信息
            <ChevronRight size={14} />
          </button>
        </div>
      )}
      <div className="footnote">
        <Network size={14} />
        局域网　{d.ip}
        <span className="ml-auto" />
        {d.online ? (
          <>
            <ShieldCheck size={14} />
            端到端加密
          </>
        ) : (
          <button className="link" onClick={() => setSheet("info")}>
            设备信息
          </button>
        )}
      </div>
      <Sheet
        title={sheet === "edit" ? "编辑设备备注" : "设备信息"}
        open={!!sheet}
        close={() => setSheet(null)}
      >
        {sheet === "edit" ? (
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              nav.updateDevice(d.id, { name: name.trim() });
              setSheet(null);
            }}
          >
            <Input value={name} maxLength={32} onChange={(e) => setName(e.target.value)} autoFocus />
            <Button variant="primary" type="submit" disabled={!name.trim()}>
              保存
            </Button>
          </form>
        ) : (
          <DeviceInfo device={d} />
        )}
      </Sheet>
    </div>
  );
}

export function AllDevicesPage({ nav }: { nav: AppNavActions }) {
  const [info, setInfo] = useState<MockDevice>();
  const [help, setHelp] = useState(false);
  return (
    <div className="page">
      <div className="between">
        <h1>我的设备</h1>
        <Button variant="secondary" size="sm" onClick={() => setHelp(true)}>
          <Plus size={15} />
          添加设备
        </Button>
      </div>
      <p className="meta mt-2">
        同一账号下的设备自动同步　·　{nav.devices.filter((d) => d.online).length} 台在线
      </p>
      {(["computer", "mobile"] as const).map((type) => {
        const list = nav.devices.filter((d) => d.category === type);
        return (
          <details open className="device-list" key={type}>
            <summary>
              <ChevronDown size={14} />
              {type === "computer" ? "电脑" : "手机与平板"}　{list.length}
            </summary>
            <div className="grouped">
              {list.map((d) => (
                <div key={d.id} className="list-row">
                  <button
                    className="row-main"
                    onClick={() =>
                      type === "computer"
                        ? nav.navigate({ kind: "device", deviceId: d.id })
                        : d.online
                          ? nav.navigate({ kind: "mobile-preview" })
                          : setInfo(d)
                    }
                  >
                    <OsTile os={d.os} tablet={d.name.includes("iPad")} online={d.online} />
                    <span className="row-label">
                      <b>{d.name}</b>
                      <small>
                        {d.systemVersion}
                        {d.isLocal && " · 本机"}
                      </small>
                    </span>
                    <span className="mono">{d.deviceCode}</span>
                    <Status online={d.online} label={!d.online ? d.lastSeen : undefined} />
                    <ChevronRight size={15} />
                  </button>
                  <IconButton title={d.name + " 设备信息"} icon={Info} onClick={() => setInfo(d)} />
                </div>
              ))}
            </div>
          </details>
        );
      })}
      <Sheet
        title={info?.name ?? "添加设备"}
        open={help || !!info}
        close={() => {
          setInfo(undefined);
          setHelp(false);
        }}
      >
        {info ? (
          <DeviceInfo device={info} />
        ) : (
          <div className="form">
            <p>在另一台电脑或手机上安装瞬连 LinkPulse，登录同一账号后即可在此查看设备。</p>
            <p>要从其他设备访问本机，请在安全设置中开启同账号控制权限。</p>
            <Button
              variant="primary"
              onClick={() => {
                setHelp(false);
                nav.navigate({ kind: "login" });
              }}
            >
              前往账号
            </Button>
          </div>
        )}
      </Sheet>
    </div>
  );
}

export function FavoritesPage({ nav }: { nav: AppNavActions }) {
  const [open, setOpen] = useState(false);
  const [code, setCode] = useState("");
  const [note, setNote] = useState("");
  const [os, setOs] = useState<MockOs>("windows");
  const exists = nav.favorites.some((f) => f.deviceCode === code);
  const known = nav.devices.find((d) => d.deviceCode === code);
  const error = exists
    ? "已收藏该设备"
    : known?.isLocal
      ? "不能收藏本机"
      : known?.category === "mobile"
        ? "请输入电脑的设备 ID"
        : "";
  return (
    <div className="page">
      <div className="between mb-5">
        <h1>常用伙伴</h1>
        <Button
          size="sm"
          variant="primary"
          onClick={() => {
            setCode("");
            setNote("");
            setOs("windows");
            setOpen(true);
          }}
        >
          <Plus size={16} />
          添加收藏设备
        </Button>
      </div>
      <div className="grouped">
        {!nav.favorites.length && <p className="empty">暂无收藏设备</p>}
        {nav.favorites.map((f) => (
          <div key={f.id} className="list-row">
            <OsTile os={f.os} online={f.online} />
            <div className="row-label">
              <b>{f.note}</b>
              <span className="mono">
                {f.deviceCode}
                <CopyButton text={f.deviceCode} />
              </span>
            </div>
            <Status online={f.online} />
            <Button variant="secondary" size="sm" onClick={() => nav.assist(f.deviceCode)}>
              连接
            </Button>
            <IconButton title="取消收藏" icon={StarOff} onClick={() => nav.removeFavorite(f.id)} />
          </div>
        ))}
      </div>
      <Sheet title="添加收藏设备" open={open} close={() => setOpen(false)}>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            if (error || code.length !== 11) return;
            const device = nav.target(code);
            nav.addFavorite({
              deviceCode: code,
              note: note.trim() || device.name,
              os: known?.os ?? os,
              online: device.online,
            });
            setOpen(false);
          }}
        >
          <label>
            设备 ID
            <Input
              autoFocus
              value={code}
              inputMode="numeric"
              onChange={(e) => setCode(formatId(e.target.value))}
              placeholder="9 位设备 ID"
            />
          </label>
          {error && <p className="error">{error}</p>}
          <label>
            备注
            <Input
              value={note}
              maxLength={32}
              onChange={(e) => setNote(e.target.value)}
              placeholder="设备名称（选填）"
            />
          </label>
          {!known && (
            <div className="between">
              操作系统
              <Segment
                items={["Windows", "macOS"] as const}
                value={os === "macos" ? "macOS" : "Windows"}
                onChange={(v) => setOs(v === "macOS" ? "macos" : "windows")}
              />
            </div>
          )}
          <Button type="submit" variant="primary" disabled={!!error || code.length !== 11}>
            确认添加
          </Button>
        </form>
      </Sheet>
    </div>
  );
}
