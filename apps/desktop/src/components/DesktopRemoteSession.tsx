import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import win11Wallpaper from "../assets/win11_bloom_wallpaper.jpg";
import { QUALITY_META, type DeviceInfo, type QualityPreset } from "../types";

interface DesktopRemoteSessionProps {
  device: DeviceInfo;
  quality: QualityPreset;
  viewOnly: boolean;
  virtualDisplay?: boolean;
  onChangeQuality: (quality: QualityPreset) => void;
  onDisconnect: () => void;
}

const QUALITY_CYCLE: QualityPreset[] = ["smooth", "balanced", "original"];

export function DesktopRemoteSession({
  device,
  quality,
  viewOnly,
  virtualDisplay: initialVirtualDisplay = false,
  onChangeQuality,
  onDisconnect,
}: DesktopRemoteSessionProps) {
  const [isToolbarOpen, setIsToolbarOpen] = useState(true);
  const [virtualDisplay, setVirtualDisplay] = useState(initialVirtualDisplay);
  const [soundOn, setSoundOn] = useState(true);
  const [keyboardCapture, setKeyboardCapture] = useState(!viewOnly);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [liveStatus, setLiveStatus] = useState("");
  const toolbarRef = useRef<HTMLDivElement>(null);

  const latency = device.latency_ms ?? 4;
  const profile = QUALITY_META[quality];

  // Modern Web Guidance toolbar roving-tabindex fallback when native focusgroup is unavailable.
  useEffect(() => {
    const bar = toolbarRef.current;
    if (!bar || "focusGroup" in HTMLElement.prototype) return;

    const getItems = () => Array.from(bar.querySelectorAll<HTMLButtonElement>("button"));
    const items = getItems();
    items.forEach((btn, idx) => {
      btn.tabIndex = idx === 0 ? 0 : -1;
    });

    const onFocusIn = (event: FocusEvent) => {
      const target = event.target as HTMLButtonElement | null;
      const current = getItems();
      if (target && current.includes(target)) {
        current.forEach((btn) => {
          btn.tabIndex = btn === target ? 0 : -1;
        });
      }
    };

    const onKeyDown = (event: KeyboardEvent) => {
      const current = getItems();
      const idx = current.indexOf(document.activeElement as HTMLButtonElement);
      if (idx === -1) return;

      const rtl = getComputedStyle(bar).direction === "rtl";
      let nextIdx: number | null = null;
      if (event.key === "ArrowRight") nextIdx = (idx + (rtl ? -1 : 1) + current.length) % current.length;
      if (event.key === "ArrowLeft") nextIdx = (idx + (rtl ? 1 : -1) + current.length) % current.length;
      if (event.key === "Home") nextIdx = 0;
      if (event.key === "End") nextIdx = current.length - 1;

      if (nextIdx !== null) {
        event.preventDefault();
        current[nextIdx]?.focus();
      }
    };

    bar.addEventListener("focusin", onFocusIn);
    bar.addEventListener("keydown", onKeyDown);
    return () => {
      bar.removeEventListener("focusin", onFocusIn);
      bar.removeEventListener("keydown", onKeyDown);
    };
  }, [isToolbarOpen]);

  const cycleQuality = () => {
    const nextIdx = (QUALITY_CYCLE.indexOf(quality) + 1) % QUALITY_CYCLE.length;
    const next = QUALITY_CYCLE[nextIdx];
    onChangeQuality(next);
    setLiveStatus(`画质已切换为${QUALITY_META[next].label}（${QUALITY_META[next].resolutionTag} ${QUALITY_META[next].fps} FPS）`);
  };

  const toggleFullscreen = async () => {
    try {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen?.();
        setIsFullscreen(true);
      } else {
        await document.exitFullscreen?.();
        setIsFullscreen(false);
      }
    } catch {
      setIsFullscreen((prev) => !prev);
    }
  };

  return (
    <main className="relative w-full min-h-screen bg-inverse-surface text-on-primary font-body overflow-hidden select-none pb-16">
      <h1 className="visually-hidden">正在远程连接 {device.name}</h1>
      <img
        src={win11Wallpaper}
        alt={`远程 ${device.os_version} 桌面`}
        className="absolute inset-0 w-full h-full object-cover"
      />

      {/* Subtle Windows Desktop Icons (Left) */}
      <div className="relative z-10 p-6 flex flex-col gap-5 w-28">
        <div className="flex flex-col items-center gap-1 text-center">
          <div className="w-10 h-10 rounded bg-surface/90 flex items-center justify-center shadow-sm">
            <span className="material-symbols-outlined text-[22px] text-primary" aria-hidden="true">
              computer
            </span>
          </div>
          <span className="font-label text-label-sm text-on-surface bg-surface/85 px-1.5 rounded-sm whitespace-nowrap">
            此电脑
          </span>
        </div>
        <div className="flex flex-col items-center gap-1 text-center">
          <div className="w-10 h-10 rounded bg-surface/90 flex items-center justify-center shadow-sm">
            <span
              className="material-symbols-outlined text-[22px] text-on-surface-variant"
              aria-hidden="true"
            >
              delete
            </span>
          </div>
          <span className="font-label text-label-sm text-on-surface bg-surface/85 px-1.5 rounded-sm whitespace-nowrap">
            回收站
          </span>
        </div>
        <div className="flex flex-col items-center gap-1 text-center">
          <div className="w-10 h-10 rounded bg-surface/90 flex items-center justify-center shadow-sm">
            <span className="material-symbols-outlined text-[22px] text-primary" aria-hidden="true">
              folder
            </span>
          </div>
          <span className="font-label text-label-sm text-on-surface bg-surface/85 px-1.5 rounded-sm whitespace-nowrap">
            工作文档
          </span>
        </div>
      </div>

      {/* Floating Top-Center Dark Translucent Session Toolbar */}
      <div className="toolbar-enter fixed top-3 left-1/2 -translate-x-1/2 z-30 flex flex-col items-center">
        <AnimatePresence mode="wait" initial={false}>
          {isToolbarOpen ? (
            <motion.div
              key="expanded"
              ref={toolbarRef}
              role="toolbar"
              aria-label="远程会话工具栏"
              {...({ focusgroup: "toolbar wrap" } as Record<string, string>)}
              initial={{ opacity: 0, y: -6, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -6, scale: 0.98 }}
              transition={{ duration: 0.22, ease: [0.32, 0.72, 0, 1] }}
              className="flex items-center gap-1 bg-inverse-surface/90 backdrop-blur-md text-on-primary rounded-full pl-3.5 pr-2 py-1.5 border border-surface/15 shadow-lg"
            >
              {/* Status */}
              <div className="flex items-center gap-2 pr-2.5 border-r border-surface/15">
                <span className="w-2 h-2 rounded-full bg-tertiary online-pulse" />
                <span className="font-mono text-mono-sm tabular-nums whitespace-nowrap">
                  {latency}ms · {profile.fps} FPS · {profile.resolutionTag}
                  {viewOnly ? " · 观看" : ""}
                </span>
              </div>

              {/* Toolbar Controls */}
              <button
                type="button"
                onClick={cycleQuality}
                title={`当前画质：${profile.label}，点击切换`}
                className="flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-full hover:bg-surface/10 transition-colors duration-state-change ease-state-change whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  hd
                </span>
                <span className="font-label text-label-sm">画质</span>
              </button>

              <button
                type="button"
                aria-pressed={virtualDisplay}
                onClick={() => {
                  setVirtualDisplay((prev) => {
                    const next = !prev;
                    setLiveStatus(next ? "已开启 SudoVDA 动态虚拟屏" : "已切换回物理显示器");
                    return next;
                  });
                }}
                className={`flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-full transition-colors duration-state-change ease-state-change whitespace-nowrap ${
                  virtualDisplay ? "bg-surface/15" : "hover:bg-surface/10"
                }`}
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  monitor
                </span>
                <span className="font-label text-label-sm">虚拟屏</span>
              </button>

              <button
                type="button"
                aria-pressed={soundOn}
                onClick={() => {
                  setSoundOn((prev) => {
                    const next = !prev;
                    setLiveStatus(next ? "远程声音已开启" : "远程声音已静音");
                    return next;
                  });
                }}
                className="flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-full hover:bg-surface/10 transition-colors duration-state-change ease-state-change whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  {soundOn ? "volume_up" : "volume_off"}
                </span>
                <span className="font-label text-label-sm">声音</span>
              </button>

              <button
                type="button"
                aria-pressed={keyboardCapture}
                onClick={() => {
                  setKeyboardCapture((prev) => {
                    const next = !prev;
                    setLiveStatus(next ? "已开启全局快捷键捕获" : "已暂停快捷键捕获");
                    return next;
                  });
                }}
                className={`flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-full transition-colors duration-state-change ease-state-change whitespace-nowrap ${
                  keyboardCapture ? "hover:bg-surface/10" : "opacity-65 hover:bg-surface/10"
                }`}
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  keyboard
                </span>
                <span className="font-label text-label-sm">键盘</span>
              </button>

              <button
                type="button"
                aria-pressed={isFullscreen}
                onClick={() => void toggleFullscreen()}
                className="flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-full hover:bg-surface/10 transition-colors duration-state-change ease-state-change whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  {isFullscreen ? "fullscreen_exit" : "fullscreen"}
                </span>
                <span className="font-label text-label-sm">全屏</span>
              </button>

              {/* Red Disconnect Button */}
              <button
                type="button"
                onClick={onDisconnect}
                className="ml-1 inline-flex items-center gap-1 px-3 py-1 min-h-[28px] rounded-full bg-error text-on-primary hover:opacity-90 active:scale-[0.98] transition-all duration-state-change ease-state-change whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  call_end
                </span>
                <span className="font-label text-label-sm">断开</span>
              </button>
            </motion.div>
          ) : (
            <motion.div
              key="collapsed"
              initial={{ opacity: 0, y: -4, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -4, scale: 0.96 }}
              transition={{ duration: 0.2, ease: [0.32, 0.72, 0, 1] }}
              className="flex items-center gap-2 bg-inverse-surface/85 backdrop-blur-md text-on-primary rounded-full px-3 py-1 border border-surface/15 shadow-md"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-tertiary online-pulse" />
              <span className="font-mono text-mono-xs tabular-nums">{latency}ms</span>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Collapse / Expand Handle */}
        <button
          type="button"
          aria-expanded={isToolbarOpen}
          aria-label={isToolbarOpen ? "收起工具栏" : "展开工具栏"}
          onClick={() => setIsToolbarOpen((prev) => !prev)}
          className="mt-1 px-4 py-0.5 rounded-full bg-inverse-surface/75 backdrop-blur-sm text-on-primary/80 hover:text-on-primary border border-surface/10 transition-colors duration-state-change"
        >
          <span className="material-symbols-outlined text-[14px]" aria-hidden="true">
            {isToolbarOpen ? "keyboard_arrow_up" : "keyboard_arrow_down"}
          </span>
        </button>

        {/* Screen reader + subtle status announcement outside toolbar */}
        <p role="status" aria-live="polite" className="visually-hidden">
          {liveStatus}
        </p>
      </div>

      {/* Windows 11 Taskbar at Bottom */}
      <footer className="fixed inset-x-0 bottom-0 z-20 h-11 bg-surface/95 backdrop-blur-md border-t border-outline-variant/60 flex items-center justify-between px-4 text-on-surface">
        <div className="w-32" aria-hidden="true" />
        <div className="flex items-center gap-2" aria-hidden="true">
          <span className="w-8 h-8 rounded flex items-center justify-center hover:bg-surface-container-low">
            <span className="material-symbols-outlined text-[20px] text-primary">window</span>
          </span>
          <span className="w-8 h-8 rounded flex items-center justify-center hover:bg-surface-container-low">
            <span className="material-symbols-outlined text-[19px] text-on-surface-variant">
              search
            </span>
          </span>
          <span className="w-8 h-8 rounded flex items-center justify-center hover:bg-surface-container-low">
            <span className="material-symbols-outlined text-[19px] text-on-surface-variant">
              folder
            </span>
          </span>
          <span className="w-8 h-8 rounded flex items-center justify-center hover:bg-surface-container-low">
            <span className="material-symbols-outlined text-[19px] text-primary">language</span>
          </span>
        </div>
        <div className="flex items-center gap-3 text-on-surface" aria-hidden="true">
          <span className="material-symbols-outlined text-[16px] text-on-surface-variant">wifi</span>
          <span className="material-symbols-outlined text-[16px] text-on-surface-variant">
            {soundOn ? "volume_up" : "volume_off"}
          </span>
          <div className="flex flex-col items-end leading-tight">
            <span className="font-mono text-mono-xs tabular-nums">23:48</span>
            <span className="font-mono text-mono-xs text-on-surface-variant tabular-nums">
              2026/12/25
            </span>
          </div>
        </div>
      </footer>
    </main>
  );
}
