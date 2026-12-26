import { useEffect, useRef, useState } from "react";
import type { LocalHostState } from "../types";

interface SettingsDialogProps {
  open: boolean;
  hostState: LocalHostState;
  serverUrl: string;
  onToggleAllowRemote: () => void;
  onSaveServerUrl: (url: string) => Promise<void>;
  onClose: () => void;
}

export function SettingsDialog({
  open,
  hostState,
  serverUrl,
  onToggleAllowRemote,
  onSaveServerUrl,
  onClose,
}: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [serverDraft, setServerDraft] = useState(serverUrl);
  const [savingServer, setSavingServer] = useState(false);

  useEffect(() => {
    setServerDraft(serverUrl);
  }, [serverUrl, open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Fallback light-dismiss for WebKit/Safari where <dialog closedby="any"> is unsupported.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;

    const isOutside = (e: PointerEvent) => {
      const rect = dialog.getBoundingClientRect();
      return (
        e.clientX < rect.left ||
        e.clientX > rect.right ||
        e.clientY < rect.top ||
        e.clientY > rect.bottom
      );
    };

    let pressedOutside = false;
    const onPointerDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onPointerUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
    };

    dialog.addEventListener("pointerdown", onPointerDown);
    dialog.addEventListener("pointerup", onPointerUp);
    return () => {
      dialog.removeEventListener("pointerdown", onPointerDown);
      dialog.removeEventListener("pointerup", onPointerUp);
    };
  }, []);

  const handleApplyServerUrl = async () => {
    const trimmed = serverDraft.trim();
    if (!trimmed || trimmed === serverUrl) return;
    setSavingServer(true);
    try {
      await onSaveServerUrl(trimmed);
      dialogRef.current?.close();
    } finally {
      setSavingServer(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: "any" } as Record<string, string>)}
      aria-labelledby="settings-dialog-title"
      onClose={() => {
        if (dialogRef.current) {
          dialogRef.current.returnValue = "";
        }
        onClose();
      }}
      className="lp-dialog p-0 m-auto w-[460px] max-w-[calc(100vw-32px)] rounded-md border border-outline-variant bg-surface text-on-surface shadow-lg overflow-hidden"
    >
      <div className="px-5 py-3.5 border-b border-outline-variant bg-background flex items-center justify-between">
        <h1 id="settings-dialog-title" className="font-headline text-headline-md text-on-surface">
          偏好设置
        </h1>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="关闭设置"
          className="inline-flex items-center justify-center w-7 h-7 rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-state-change"
        >
          <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
            close
          </span>
        </button>
      </div>

      <div className="p-5 flex flex-col gap-4">
        <div className="flex items-center justify-between gap-3 px-3.5 py-3 rounded border border-outline-variant bg-background/50">
          <div className="flex flex-col gap-0.5 min-w-0">
            <span className="font-label text-label-md text-on-surface">允许本机被远程</span>
            <span className="font-mono text-mono-xs text-on-surface-variant tabular-nums truncate">
              {hostState.local_ip}:{hostState.host_port} · 局域网 mDNS 广播
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={hostState.allow_remote}
            aria-label="允许本机被远程"
            onClick={onToggleAllowRemote}
            className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors duration-spring-switch ease-spring-switch ${
              hostState.allow_remote ? "bg-primary" : "bg-surface-container-high"
            }`}
          >
            <span
              className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-surface shadow-sm transition-transform duration-spring-switch ease-spring-switch ${
                hostState.allow_remote ? "translate-x-4" : "translate-x-0"
              }`}
            />
          </button>
        </div>

        <div className="px-3.5 py-3 rounded border border-outline-variant bg-background/50 flex flex-col gap-2">
          <label
            htmlFor="settings-server-url"
            className="font-label text-label-sm text-on-surface"
          >
            控制服务器
          </label>
          <div className="flex items-center gap-2">
            <input
              id="settings-server-url"
              type="url"
              value={serverDraft}
              onChange={(e) => setServerDraft(e.target.value)}
              placeholder="http://127.0.0.1:8787"
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              className="flex-1 min-w-0 px-2.5 py-1.5 rounded bg-surface border border-outline-variant font-mono text-mono-xs text-on-surface focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none"
            />
            <button
              type="button"
              disabled={savingServer || serverDraft.trim() === serverUrl}
              onClick={() => void handleApplyServerUrl()}
              className="px-3 py-1.5 rounded bg-primary text-on-primary font-label text-label-sm hover:opacity-90 disabled:opacity-45 active:scale-[0.98] transition-all duration-state-change"
            >
              {savingServer ? "保存中…" : "应用"}
            </button>
          </div>
        </div>

        <div className="divide-y divide-outline-variant border border-outline-variant rounded overflow-hidden">
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">串流渲染窗口</span>
            <span className="font-mono text-mono-sm text-on-surface">
              纯原生 GPU（Metal / D3D11）
            </span>
          </div>
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">被控串流内核</span>
            <span className="font-body text-body-sm text-on-surface">
              Apollo + SudoVDA / SCK
            </span>
          </div>
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">传输策略</span>
            <span className="font-body text-body-sm text-on-surface">
              v1 局域网直连（v2 预留 P2P）
            </span>
          </div>
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">开源协议</span>
            <span className="font-mono text-mono-sm text-on-surface">GPL-3.0-or-later</span>
          </div>
        </div>
      </div>

      <form
        method="dialog"
        className="px-5 py-3 border-t border-outline-variant bg-background/60 flex justify-end"
      >
        <button
          type="submit"
          value="close"
          autoFocus
          className="inline-flex items-center justify-center px-4 py-1.5 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
        >
          完成
        </button>
      </form>
    </dialog>
  );
}
