import { useCallback, useEffect, useMemo, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { Radio, X } from "lucide-react";
import {
  disconnectHostSession,
  isTauriRuntime,
  listTrustedClients,
} from "../lib/tauriBridge";
import type {
  HostControlledPeer,
  HostControlledSnapshot,
  HostRuntimeStatus,
} from "../types";

export const HOST_CONTROLLED_STATE_EVENT = "linkpulse://host-controlled-state";

export function formatElapsedDuration(
  startedAtMs: number | null | undefined,
  nowMs: number = Date.now()
): string {
  if (!startedAtMs || !Number.isFinite(startedAtMs)) return "00:00:00";
  const totalSec = Math.max(0, Math.floor((nowMs - startedAtMs) / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
}

export function parseHostControlledFromUrl(
  search: string = typeof window !== "undefined" ? window.location.search : ""
): HostControlledSnapshot {
  const params = new URLSearchParams(search);
  const rawCount = Number.parseInt(params.get("count") ?? "1", 10);
  const active_sessions = Number.isFinite(rawCount) && rawCount >= 0 ? rawCount : 1;
  const rawName = (params.get("name") ?? "").trim();
  const view_only = params.get("view_only") === "1" || params.get("view_only") === "true";
  const rawStarted = Number.parseInt(params.get("started_at") ?? "", 10);
  const started_at_ms =
    Number.isFinite(rawStarted) && rawStarted > 0 ? rawStarted : Date.now();

  const controllers: HostControlledPeer[] = rawName
    ? [{ uuid: "initial", name: rawName, view_only }]
    : [];

  return {
    active_sessions,
    controllers,
    started_at_ms: active_sessions > 0 ? started_at_ms : null,
  };
}

export interface HostControlledBarProps {
  initialSnapshot?: HostControlledSnapshot | null;
  search?: string;
}

/**
 * Lightweight 1:1 UU-Remote-style top-center floating status pill displayed on the controlled
 * desktop whenever another device is actively controlling this PC (`?window=host-controlled`).
 */
export function HostControlledBar({
  initialSnapshot,
  search,
}: HostControlledBarProps = {}) {
  const [snapshot, setSnapshot] = useState<HostControlledSnapshot>(
    () => initialSnapshot ?? parseHostControlledFromUrl(search)
  );
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [disconnecting, setDisconnecting] = useState(false);

  const closeOverlayWindow = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const { getCurrentWindow } = await import("@tauri-apps/api/window");
      await getCurrentWindow().close();
    } catch {
      // Ignore outside Tauri runtime
    }
  }, []);

  // Tick elapsed duration every second while controlled
  useEffect(() => {
    if (snapshot.active_sessions <= 0) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [snapshot.active_sessions]);

  // Subscribe to real-time controlled-host events & hydrate controller name if missing
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      try {
        const u1 = await listen<HostControlledSnapshot>(
          HOST_CONTROLLED_STATE_EVENT,
          (event) => {
            if (!active) return;
            const next = event.payload;
            setSnapshot(next);
            if (!next || next.active_sessions <= 0) {
              void closeOverlayWindow();
            }
          }
        );
        unlisteners.push(u1);

        const u2 = await listen<HostRuntimeStatus>(
          "linkpulse://host-runtime-status",
          (event) => {
            if (!active) return;
            const st = event.payload;
            if (!st.allow_remote || !st.engine_running || st.active_sessions <= 0) {
              setSnapshot({ active_sessions: 0, controllers: [], started_at_ms: null });
              void closeOverlayWindow();
            } else {
              setSnapshot((prev) => ({
                ...prev,
                active_sessions: Math.max(st.active_sessions, prev.controllers.length),
                started_at_ms: prev.started_at_ms ?? Date.now(),
              }));
            }
          }
        );
        unlisteners.push(u2);
      } catch {
        // Ignore if listener setup is unavailable in non-Tauri preview
      }

      if (snapshot.controllers.length === 0) {
        try {
          const clients = await listTrustedClients();
          if (!active) return;
          const connected = clients.filter((c) => c.connected);
          if (connected.length > 0) {
            setSnapshot((prev) => ({
              active_sessions: Math.max(prev.active_sessions, connected.length),
              controllers: connected.map((c) => ({
                uuid: c.uuid,
                name: c.name.trim() || "远程控制端",
                view_only:
                  !c.permission.input_mouse &&
                  !c.permission.input_keyboard &&
                  !c.permission.input_touch,
              })),
              started_at_ms: prev.started_at_ms ?? Date.now(),
            }));
          }
        } catch {
          // Ignore hydration errors (e.g. client locked)
        }
      }
    };

    void setup();
    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        try {
          unlisten();
        } catch {
          // Ignore teardown errors
        }
      }
    };
  }, [closeOverlayWindow, snapshot.controllers.length]);

  const handleDisconnectAll = async () => {
    if (disconnecting) return;
    setDisconnecting(true);
    try {
      await disconnectHostSession(null);
      await closeOverlayWindow();
    } catch {
      setDisconnecting(false);
    }
  };

  const statusDisplay = useMemo(() => {
    const count = Math.max(snapshot.active_sessions, snapshot.controllers.length);
    const first = snapshot.controllers[0];
    const allViewOnly =
      snapshot.controllers.length > 0 &&
      snapshot.controllers.every((c) => c.view_only);
    if (count > 1) {
      return {
        name: "",
        suffix: `当前有 ${count} 台设备正在控制此电脑`,
        full: `当前有 ${count} 台设备正在控制此电脑`,
      };
    }
    if (first?.name) {
      const suffix = allViewOnly ? "正在观看此电脑" : "正在控制此电脑";
      return {
        name: first.name,
        suffix,
        full: `${first.name} ${suffix}`,
      };
    }
    const fallback = allViewOnly ? "本机正在被远程观看" : "本机正在被远程控制";
    return { name: "", suffix: fallback, full: fallback };
  }, [snapshot.active_sessions, snapshot.controllers]);

  const elapsed = formatElapsedDuration(snapshot.started_at_ms, nowMs);

  return (
    <div
      className="uu-controlled-bar-stage"
      data-testid="host-controlled-bar"
    >
      <div className="uu-controlled-bar" role="status" aria-live="polite">
        <div
          className="uu-controlled-bar-drag"
          data-tauri-drag-region=""
          title={statusDisplay.full}
        >
          <span className="uu-controlled-pulse" aria-hidden="true">
            <span className="uu-controlled-pulse-ring" />
            <Radio size={13} className="uu-controlled-pulse-icon" />
          </span>
          <span className="uu-controlled-bar-text">
            {statusDisplay.name && (
              <span className="uu-controlled-bar-name">{statusDisplay.name}</span>
            )}
            <span className="uu-controlled-bar-suffix">{statusDisplay.suffix}</span>
          </span>
          <span className="uu-controlled-bar-time mono">{elapsed}</span>
        </div>

        <div className="uu-controlled-bar-actions">
          <button
            type="button"
            className="uu-controlled-bar-disconnect"
            disabled={disconnecting}
            onClick={() => void handleDisconnectAll()}
          >
            {disconnecting ? "断开中…" : "断开"}
          </button>
          <button
            type="button"
            className="uu-controlled-bar-close"
            aria-label="隐藏提示条"
            title="隐藏悬浮提示条（主窗口与托盘仍保留被控状态）"
            onClick={() => void closeOverlayWindow()}
          >
            <X size={13} />
          </button>
        </div>
      </div>
    </div>
  );
}

export default HostControlledBar;
