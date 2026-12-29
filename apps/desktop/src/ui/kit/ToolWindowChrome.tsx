import type { ReactNode } from "react";
import { Activity, Minus, Square, X } from "lucide-react";
import { isTauriRuntime } from "../../lib/tauriBridge";
import { isMacPlatform } from "./platform";

export function ToolWindowChrome({
  title,
  rightSlot,
}: {
  title: string;
  rightSlot?: ReactNode;
}) {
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

  return (
    <header
      className={`lp-global-nav ${isMac ? "mac-tool-nav" : ""}`}
      data-tauri-drag-region=""
    >
      <div className="lp-brand truncate">
        <span className="lp-brand-mark" aria-hidden="true">
          <Activity size={13} strokeWidth={2.2} />
        </span>
        <span className="truncate">{title}</span>
      </div>
      <div className="lp-nav-actions">
        {rightSlot}
        {showWinControls && (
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
        )}
      </div>
    </header>
  );
}
