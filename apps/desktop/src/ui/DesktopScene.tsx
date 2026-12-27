import { useState } from "react";
import alpine from "../assets/alpenglow.jpg";
import bloom from "../assets/win11_bloom_wallpaper.jpg";
import {
  BatteryFull,
  ChevronLeft,
  ChevronRight,
  Columns2,
  Compass,
  FileText,
  Folder,
  Image,
  Mail,
  MessageCircle,
  Music,
  NotebookText,
  Search,
  Settings,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Wifi,
  type LucideIcon,
} from "lucide-react";
import { isTauriRuntime } from "../lib/tauriBridge";
import { OsTile } from "./OsIcon";
import type { MockOs } from "./types";

const dock: [string, LucideIcon, string][] = [
  ["访达", Folder, "#39aaff"],
  ["浏览器", Compass, "#168ffc"],
  ["信息", MessageCircle, "#28cf54"],
  ["邮件", Mail, "#218efe"],
  ["照片", Image, "#ef758d"],
  ["备忘录", NotebookText, "#ffbc23"],
  ["音乐", Music, "#fa365b"],
  ["终端", Terminal, "#333942"],
  ["系统设置", Settings, "#8993a1"],
  ["废纸篓", Trash2, "#a6aec3"],
];

/**
 * Decorative OS wallpaper thumbnail for device cards and browser/mobile UI design previews.
 * Architecture guard: In Tauri desktop runtime (`isTauriRuntime()`), interactive WebView
 * remote-session rendering is strictly disabled because real video sessions run exclusively
 * in native Metal / D3D11 GPU windows.
 */
export function DesktopScene({
  os,
  interactive = false,
  session = false,
  display = 1,
}: {
  os: MockOs;
  interactive?: boolean;
  session?: boolean;
  display?: number;
}) {
  const mac = os === "macos";
  const allowInteractive = interactive && !isTauriRuntime();
  const allowSessionDemo = session && !isTauriRuntime();
  const [windowName, setWindowName] = useState("访达");
  const [selection, setSelection] = useState("");
  const [section, setSection] = useState("文稿");
  const [zoom, setZoom] = useState(false);
  const files =
    section === "文稿"
      ? ["项目资料", "设计归档", "产品需求文档.md", "交互说明.pdf"]
      : ["工作区", "归档", "工作记录.md"];
  const date = new Date();
  return (
    <div
      className={`scene ${mac ? "alpine" : "bloom"} ${display === 2 ? "second" : ""}`}
      style={{ backgroundImage: `url("${mac ? alpine : bloom}")` }}
      aria-hidden={!allowInteractive}
      inert={!allowInteractive}
    >
      {mac && (
        <div className="menubar">
          <OsTile os="macos" size="sm" />
          <b>{windowName || "访达"}</b>文件　编辑　显示　前往　窗口　帮助
          <span className="ml-auto" />
          <BatteryFull />
          <Wifi />
          <Search />
          <SlidersHorizontal />
          {date.toLocaleDateString("zh-CN", { month: "long", day: "numeric" })}　
          {date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}
        </div>
      )}
      <div className="desktop-icons">
        {["工作区", "项目资料"].map((f) => (
          <button
            key={f}
            onClick={() => {
              if (!allowInteractive) return;
              setSection(f);
              setWindowName("访达");
            }}
          >
            <Folder fill="#64c3fc" />
            {f}
          </button>
        ))}
      </div>
      {allowSessionDemo && windowName && (
        <div className={`finder ${zoom ? "zoomed" : ""}`}>
          <div className="finder-side">
            <div className="lights">
              {["关闭", "最小化", "缩放"].map((t, i) => (
                <button
                  key={t}
                  title={t}
                  onClick={() => (i === 2 ? setZoom(!zoom) : setWindowName(""))}
                />
              ))}
            </div>
            <small>个人收藏</small>
            {["桌面", "文稿", "下载", "图片"].map((x) => (
              <button
                key={x}
                className={section === x ? "chosen" : ""}
                onClick={() => {
                  setWindowName("访达");
                  setSection(x);
                }}
              >
                <Folder />
                {x}
              </button>
            ))}
          </div>
          <div className="finder-panel">
            <div className="finder-title">
              <ChevronLeft />
              <ChevronRight />
              <b>{windowName === "访达" ? section : windowName}</b>
              <Columns2 className="ml-auto" />
              <Search />
            </div>
            {windowName === "访达" ? (
              files.map((x, i) => (
                <button
                  key={x}
                  className={selection === x ? "chosen" : ""}
                  onDoubleClick={() => i < 2 && setSection(x)}
                  onClick={() => setSelection(x)}
                >
                  {i < 2 ? <Folder fill="#60c9fa" /> : <FileText />}
                  {x}
                  <span className="ml-auto">{i < 2 ? "文件夹" : i === 2 ? "86 KB" : "6.1 MB"}</span>
                </button>
              ))
            ) : windowName === "照片" ? (
              <div className="photo alpine" style={{ backgroundImage: `url("${alpine}")` }} />
            ) : windowName === "终端" ? (
              <pre className="p-3">~ % ▏</pre>
            ) : (
              <div className="finder-empty">{windowName} · 暂无内容</div>
            )}
          </div>
        </div>
      )}
      <div className="dock">
        {!mac && <OsTile os="windows" size="sm" />}
        {dock.map(([name, Icon, color], i) => (
          <button
            key={name}
            style={{ backgroundColor: color }}
            title={!mac && !i ? "资源管理器" : name}
            onClick={() => {
              if (allowInteractive) setWindowName(name);
            }}
          >
            {!i && mac ? <span className="face">◡</span> : <Icon />}
          </button>
        ))}
        {!mac && (
          <span className="win-tray">
            <Wifi />
            {date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" })}
          </span>
        )}
      </div>
    </div>
  );
}
