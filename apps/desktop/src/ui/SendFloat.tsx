import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { CheckCircle2, CloudUpload, FileUp, ShieldAlert, X } from "lucide-react";
import { isTauriRuntime } from "../lib/tauriBridge";
import type { TransferItem } from "../types";

export interface DesktopTransferEventPayload {
  kind: string;
  item: TransferItem;
  message: string;
  timestamp: string;
}

export interface SendFloatProps {
  /** Optional peer label displayed in the subtle header pill. */
  peerName?: string;
  /** Optional callback invoked after closing/hiding the floating window. */
  onClose?: () => void;
  /** Optional callback invoked whenever files are enqueued into the unified TransferSink. */
  onEnqueued?: (items: TransferItem[]) => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value >= 10 || unitIndex === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[unitIndex]}`;
}

function formatError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "文件入队失败，请确认当前会话仍开启文件权限";
}

/**
 * Minimalist Apple-style host-side send-float drop overlay (`send-float` Tauri window).
 *
 * Files dropped onto this overlay are forwarded directly to `send_float_enqueue_drop`
 * so they converge into the single unified `TransferSink` queue alongside File Manager,
 * native GPU window drops, and clipboard file transfers.
 */
export function SendFloat({ peerName, onClose, onEnqueued }: SendFloatProps) {
  const [isDragOver, setIsDragOver] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [recentItems, setRecentItems] = useState<TransferItem[]>([]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const enqueuePaths = useCallback(
    async (paths: string[]) => {
      const cleaned = paths.map((p) => p.trim()).filter((p) => p.length > 0);
      if (cleaned.length === 0) return;

      if (!isTauriRuntime()) {
        setErrorMessage("纯浏览器预览模式无法读取本地文件路径，请在桌面客户端中拖拽发送");
        return;
      }

      setSubmitting(true);
      setErrorMessage(null);
      setStatusMessage(null);
      try {
        const enqueued = await invoke<TransferItem[]>("send_float_enqueue_drop", {
          paths: cleaned,
        });
        setRecentItems((prev) => {
          const merged = [...enqueued, ...prev];
          const seen = new Set<string>();
          return merged
            .filter((item) => {
              if (seen.has(item.transfer_id)) return false;
              seen.add(item.transfer_id);
              return true;
            })
            .slice(0, 4);
        });
        setStatusMessage(`已将 ${enqueued.length} 个文件加入发送队列`);
        onEnqueued?.(enqueued);
      } catch (err) {
        setErrorMessage(formatError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [onEnqueued]
  );

  const handleClose = useCallback(async () => {
    if (isTauriRuntime()) {
      await invoke<boolean>("send_float_set_visible", { visible: false }).catch(() => false);
    }
    onClose?.();
  }, [onClose]);

  useEffect(() => {
    if (!isTauriRuntime()) return;

    let cancelled = false;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      try {
        const unlistenDrop = await getCurrentWebview().onDragDropEvent((event) => {
          const payload = event.payload;
          if (payload.type === "enter" || payload.type === "over") {
            setIsDragOver(true);
          } else if (payload.type === "leave") {
            setIsDragOver(false);
          } else if (payload.type === "drop") {
            setIsDragOver(false);
            void enqueuePaths(payload.paths);
          }
        });
        if (cancelled) {
          unlistenDrop();
        } else {
          unlisteners.push(unlistenDrop);
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMessage(formatError(err));
        }
      }

      try {
        const unlistenTransfer = await listen<DesktopTransferEventPayload>(
          "linkpulse://transfer-event",
          (event) => {
            const { item, message } = event.payload;
            if (item.source_kind !== "host_send_float") return;
            setRecentItems((prev) => {
              const filtered = prev.filter((it) => it.transfer_id !== item.transfer_id);
              return [item, ...filtered].slice(0, 4);
            });
            setStatusMessage(message);
          }
        );
        if (cancelled) {
          unlistenTransfer();
        } else {
          unlisteners.push(unlistenTransfer);
        }
      } catch {
        // Ignore listener registration errors during teardown.
      }
    };

    void setup();

    return () => {
      cancelled = true;
      for (const unlisten of unlisteners) {
        try {
          unlisten();
        } catch {
          // Ignore already-disposed listener errors.
        }
      }
    };
  }, [enqueuePaths]);

  return (
    <div
      className="h-screen w-screen select-none p-2"
      style={{ background: "transparent" }}
      onDragOver={(e) => {
        e.preventDefault();
        setIsDragOver(true);
      }}
      onDragLeave={() => setIsDragOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setIsDragOver(false);
        if (!isTauriRuntime()) {
          setErrorMessage("纯浏览器预览模式无法获取系统绝对路径，请在桌面端使用发送浮窗");
        }
      }}
    >
      <div
        className="flex h-full w-full flex-col overflow-hidden rounded-2xl border shadow-xl transition-all duration-150"
        style={{
          background: "var(--sheet, rgba(252, 252, 255, 0.92))",
          borderColor: isDragOver ? "var(--blue, #076bd6)" : "var(--line, rgba(0,0,0,0.12))",
          backdropFilter: "blur(28px) saturate(170%)",
          WebkitBackdropFilter: "blur(28px) saturate(170%)",
        }}
      >
        <header
          data-tauri-drag-region
          className="flex items-center justify-between border-b px-3 py-2"
          style={{ borderColor: "var(--line, rgba(0,0,0,0.08))" }}
        >
          <div className="flex min-w-0 items-center gap-2">
            <span
              className="inline-flex h-5 w-5 items-center justify-center rounded-md text-white"
              style={{ background: "linear-gradient(150deg, #3faaff, #0068ee 80%)" }}
            >
              <FileUp size={12} strokeWidth={2.4} />
            </span>
            <span className="truncate text-xs font-semibold">
              {peerName ? `发送给 ${peerName}` : "发送给主控端"}
            </span>
          </div>
          <button
            type="button"
            aria-label="关闭发送浮窗"
            title="隐藏发送浮窗"
            onClick={() => void handleClose()}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md opacity-70 transition hover:opacity-100"
            style={{ background: "transparent" }}
          >
            <X size={14} />
          </button>
        </header>

        <main className="flex flex-1 flex-col justify-center gap-2 p-3">
          <div
            className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed px-3 py-3 text-center transition-colors duration-150"
            style={{
              borderColor: isDragOver ? "var(--blue, #076bd6)" : "var(--line, rgba(0,0,0,0.18))",
              background: isDragOver ? "rgba(7, 107, 214, 0.08)" : "rgba(128, 134, 148, 0.04)",
            }}
          >
            <CloudUpload
              size={22}
              strokeWidth={1.8}
              style={{ color: isDragOver ? "var(--blue, #076bd6)" : "var(--sub, #6b7280)" }}
            />
            <p className="mt-1.5 text-xs font-medium leading-snug">
              {submitting ? "正在加入统一传输队列…" : "拖拽文件到此处直接发送给主控端"}
            </p>
            <p className="mt-0.5 text-[11px] opacity-65">
              经 :48191 安全通道统一排队传输
            </p>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="flex items-start gap-1.5 rounded-lg px-2.5 py-1.5 text-[11px]"
              style={{
                background: "rgba(199, 49, 41, 0.1)",
                color: "var(--red, #c73129)",
              }}
            >
              <ShieldAlert size={13} className="mt-0.5 shrink-0" />
              <span className="leading-tight">{errorMessage}</span>
            </div>
          )}

          {!errorMessage && statusMessage && (
            <div
              role="status"
              className="flex items-center gap-1.5 truncate text-[11px]"
              style={{ color: "var(--green, #21934c)" }}
            >
              <CheckCircle2 size={13} className="shrink-0" />
              <span className="truncate">{statusMessage}</span>
            </div>
          )}

          {recentItems.length > 0 && (
            <ul className="space-y-1">
              {recentItems.slice(0, 2).map((item) => (
                <li
                  key={item.transfer_id}
                  className="flex items-center justify-between gap-2 rounded-md px-2 py-1 text-[11px]"
                  style={{ background: "var(--hover, rgba(0,0,0,0.04))" }}
                >
                  <span className="truncate font-medium">{item.file_name}</span>
                  <span className="shrink-0 opacity-65">{formatBytes(item.total_bytes)}</span>
                </li>
              ))}
            </ul>
          )}
        </main>
      </div>
    </div>
  );
}

export default SendFloat;
