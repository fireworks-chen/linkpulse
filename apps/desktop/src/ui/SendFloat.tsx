import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { CheckCircle2, CloudUpload, FileUp, ShieldAlert, X } from "lucide-react";
import { isClientLockedError, isTauriRuntime } from "../lib/tauriBridge";
import type {
  HostRuntimeStatus,
  SessionEndedEvent,
  TransferItem,
} from "../types";
import type { SessionGrantLike } from "./types";

export const SEND_FLOAT_STATE_EVENT = "linkpulse://send-float-state";
export const SESSION_GRANT_REVOKED_EVENT = "linkpulse://session-grant-revoked";

export interface DesktopTransferEventPayload {
  kind: string;
  item: TransferItem;
  message: string;
  timestamp: string;
}

export interface SendFloatSessionState {
  /** Optional live hosted session ID. */
  sessionId?: string | null;
  /** Authenticated peer ID bound to the active hosted session. */
  peerId: string | null;
  /** Optional display label for the bound peer. */
  peerName?: string | null;
  /** True only while an incoming hosted session is currently active. */
  activeHostedSession: boolean;
  /**
   * Directional file upload grant for this live hosted session
   * (`allowed_permissions.tools.file_upload`), NEVER broad client-wide permissions.
   */
  fileUploadGranted: boolean;
  /** True when the live session or its grant has been revoked. */
  revoked: boolean;
  /** Optional backend explanation when revoked or denied. */
  revocationReason?: string | null;
}

export interface SendFloatDropGate {
  authorized: boolean;
  peerId: string | null;
  reason: string | null;
}

export interface SendFloatProps {
  /** Optional peer label displayed in the header pill. */
  peerName?: string;
  /** Optional explicit bound peer ID for the live hosted session. */
  peerId?: string | null;
  /** Optional explicit live hosted session active flag. */
  activeHostedSession?: boolean;
  /** Optional directional session grant for the live hosted session. */
  sessionGrant?: SessionGrantLike | null;
  /** Optional structured live session/float state passed from backend or parent. */
  sessionState?: SendFloatSessionState | null;
  /** Optional override for URL query string parsing (useful in unit tests). */
  search?: string;
  /** Optional callback invoked after closing/hiding the floating window. */
  onClose?: () => void;
  /** Optional callback invoked whenever files are enqueued into the unified TransferSink. */
  onEnqueued?: (items: TransferItem[]) => void;
}

interface SessionGrantRevokedPayload {
  session_id?: string | null;
  target_device_id?: string | null;
  assist_id?: string | null;
  reason?: string | null;
}

function isGrantExpired(expiresAt: string | undefined, nowMs: number): boolean {
  if (!expiresAt) return false;
  const parsed = Date.parse(expiresAt);
  return Number.isFinite(parsed) && parsed <= nowMs;
}

function parseBoolParam(raw: string | null): boolean | null {
  if (raw === null) return null;
  const lower = raw.trim().toLowerCase();
  if (lower === "1" || lower === "true" || lower === "yes") return true;
  if (lower === "0" || lower === "false" || lower === "no") return false;
  return null;
}

/**
 * Parses backend-provided live hosted session parameters from the send-float window URL,
 * staying strictly fail-closed when directional `file_upload` authorization or `peer_id` is absent.
 */
export function parseSendFloatSessionFromUrl(
  search: string = typeof window !== "undefined" ? window.location.search : ""
): SendFloatSessionState | null {
  const params = new URLSearchParams(search);
  const peerId = (params.get("peer_id") ?? params.get("peerId"))?.trim() || null;
  const peerName = (params.get("peer_name") ?? params.get("peerName"))?.trim() || null;
  const sessionId = (params.get("session_id") ?? params.get("sessionId"))?.trim() || null;
  const uploadFlag = parseBoolParam(
    params.get("file_upload") ?? params.get("fileUpload") ?? params.get("file_upload_granted")
  );
  const revokedFlag = parseBoolParam(params.get("revoked"));
  const activeFlag = parseBoolParam(
    params.get("active") ?? params.get("active_hosted_session")
  );

  if (
    !peerId &&
    !sessionId &&
    uploadFlag === null &&
    revokedFlag === null &&
    activeFlag === null
  ) {
    return null;
  }

  return {
    sessionId,
    peerId,
    peerName,
    activeHostedSession: activeFlag ?? Boolean(peerId),
    fileUploadGranted: uploadFlag === true,
    revoked: revokedFlag === true,
    revocationReason: params.get("reason")?.trim() || null,
  };
}

/**
 * Normalizes backend-emitted `linkpulse://send-float-state` payloads into a strict
 * directional `SendFloatSessionState` (never consulting broad client-wide permissions).
 */
export function normalizeSendFloatStateEvent(payload: unknown): SendFloatSessionState | null {
  if (!payload || typeof payload !== "object") return null;
  const rec = payload as Record<string, unknown>;
  const peerRaw =
    typeof rec.active_peer_id === "string"
      ? rec.active_peer_id
      : typeof rec.peer_id === "string"
        ? rec.peer_id
        : typeof rec.peerId === "string"
          ? rec.peerId
          : null;
  const peerNameRaw =
    typeof rec.peer_name === "string"
      ? rec.peer_name
      : typeof rec.peerName === "string"
        ? rec.peerName
        : null;
  const sessionIdRaw =
    typeof rec.session_id === "string"
      ? rec.session_id
      : typeof rec.sessionId === "string"
        ? rec.sessionId
        : null;
  const active = Boolean(
    rec.active_hosted_session ?? rec.activeHostedSession ?? false
  );
  const revoked = Boolean(rec.revoked ?? false);

  let fileUploadGranted = false;
  if (typeof rec.file_upload_granted === "boolean") {
    fileUploadGranted = rec.file_upload_granted;
  } else if (typeof rec.fileUploadGranted === "boolean") {
    fileUploadGranted = rec.fileUploadGranted;
  } else if (typeof rec.file_upload === "boolean") {
    fileUploadGranted = rec.file_upload;
  } else if (
    rec.allowed_permissions &&
    typeof rec.allowed_permissions === "object"
  ) {
    const tools = (rec.allowed_permissions as Record<string, unknown>).tools;
    if (tools && typeof tools === "object") {
      fileUploadGranted = Boolean((tools as Record<string, unknown>).file_upload);
    }
  }

  const reason =
    typeof rec.revocation_reason === "string"
      ? rec.revocation_reason
      : typeof rec.reason === "string"
        ? rec.reason
        : null;

  return {
    sessionId: sessionIdRaw?.trim() || null,
    peerId: peerRaw?.trim() || null,
    peerName: peerNameRaw?.trim() || null,
    activeHostedSession: active,
    fileUploadGranted,
    revoked,
    revocationReason: reason?.trim() || null,
  };
}

/**
 * Pure fail-closed gate evaluator for the host send-float overlay.
 *
 * Requires ALL of:
 * 1. Live hosted session (`activeHostedSession === true`),
 * 2. Non-empty bound peer ID (`peerId`),
 * 3. Directional `file_upload` grant (`fileUploadGranted === true`),
 * 4. Non-revoked & non-expired live grant.
 */
export function evaluateSendFloatDropGate(
  state: SendFloatSessionState | null | undefined,
  grant?: SessionGrantLike | null,
  nowMs: number = Date.now()
): SendFloatDropGate {
  if (!state) {
    return {
      authorized: false,
      peerId: null,
      reason: "尚未获取到活跃被控会话的定向文件上传授权，已禁用发送浮窗",
    };
  }

  if (state.revoked || grant?.revoked) {
    return {
      authorized: false,
      peerId: null,
      reason:
        state.revocationReason?.trim() ||
        "当前被控会话或文件上传授权已被撤销，已停用发送浮窗",
    };
  }

  if (grant && isGrantExpired(grant.expires_at, nowMs)) {
    return {
      authorized: false,
      peerId: null,
      reason: "当前被控会话授权已过期，已停用发送浮窗",
    };
  }

  if (!state.activeHostedSession) {
    return {
      authorized: false,
      peerId: null,
      reason: "当前无活跃被控会话，已隐藏并停用拖拽发送区域",
    };
  }

  const cleanPeerId = state.peerId?.trim() || "";
  if (!cleanPeerId) {
    return {
      authorized: false,
      peerId: null,
      reason: "当前被控会话缺少绑定的对端身份，已按安全策略禁止投递",
    };
  }

  const directionalUploadAllowed = grant
    ? state.fileUploadGranted && Boolean(grant.allowed_permissions.tools.file_upload)
    : state.fileUploadGranted;

  if (!directionalUploadAllowed) {
    return {
      authorized: false,
      peerId: cleanPeerId,
      reason: "当前被控会话未授予单向文件上传权限 (file_upload)，已禁用拖拽发送",
    };
  }

  return {
    authorized: true,
    peerId: cleanPeerId,
    reason: null,
  };
}

/**
 * Submits dropped local file paths through `send_float_enqueue_drop` ONLY when the live
 * hosted session has directional `file_upload` authorization bound to a concrete `peerId`.
 */
export async function submitSendFloatDrop(
  paths: string[],
  gate: SendFloatDropGate,
  invokeFn: typeof invoke = invoke
): Promise<TransferItem[]> {
  if (!gate.authorized || !gate.peerId) {
    throw new Error(
      gate.reason ?? "当前被控会话未授予单向文件上传权限，已拒绝拖拽发送"
    );
  }
  const cleaned = paths.map((p) => p.trim()).filter((p) => p.length > 0);
  if (cleaned.length === 0) {
    throw new Error("未检测到有效的本地文件路径");
  }
  if (!isTauriRuntime()) {
    throw new Error("纯浏览器预览模式无法读取本地文件路径，请在桌面客户端中拖拽发送");
  }
  return invokeFn<TransferItem[]>("send_float_enqueue_drop", {
    paths: cleaned,
    peerId: gate.peerId,
  });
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
  return "文件入队失败，请确认当前会话仍开启单向文件上传权限";
}

function buildInitialSessionState(props: SendFloatProps): SendFloatSessionState | null {
  if (props.sessionState !== undefined) {
    return props.sessionState;
  }
  if (props.peerId !== undefined || props.sessionGrant !== undefined || props.activeHostedSession !== undefined) {
    const cleanPeer = props.peerId?.trim() || null;
    const grant = props.sessionGrant ?? null;
    return {
      peerId: cleanPeer,
      peerName: props.peerName ?? null,
      activeHostedSession: props.activeHostedSession ?? Boolean(cleanPeer),
      fileUploadGranted: Boolean(grant?.allowed_permissions.tools.file_upload),
      revoked: Boolean(grant?.revoked),
    };
  }
  return parseSendFloatSessionFromUrl(props.search);
}

/**
 * Minimalist Apple-style host-side send-float drop overlay (`send-float` Tauri window).
 *
 * Strictly bound to the LIVE hosted session's authenticated peer ID and directional
 * `file_upload` grant (never broad client-wide permissions). Automatically disables
 * and hides the drop target whenever upload authorization is missing, expired, or revoked.
 */
export function SendFloat(props: SendFloatProps) {
  const { peerName, sessionGrant, onClose, onEnqueued } = props;
  const [liveSessionState, setLiveSessionState] = useState<SendFloatSessionState | null>(() =>
    buildInitialSessionState(props)
  );
  const [isDragOver, setIsDragOver] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [recentItems, setRecentItems] = useState<TransferItem[]>([]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const effectiveSessionState = useMemo<SendFloatSessionState | null>(() => {
    if (props.sessionState !== undefined) return props.sessionState;
    return liveSessionState;
  }, [liveSessionState, props.sessionState]);

  const gate = useMemo(
    () => evaluateSendFloatDropGate(effectiveSessionState, sessionGrant),
    [effectiveSessionState, sessionGrant]
  );

  const gateRef = useRef(gate);
  gateRef.current = gate;

  const sessionStateRef = useRef(effectiveSessionState);
  sessionStateRef.current = effectiveSessionState;

  const resolvedPeerLabel =
    peerName?.trim() ||
    effectiveSessionState?.peerName?.trim() ||
    gate.peerId ||
    "主控端";

  const hideFloatWindow = useCallback(async () => {
    if (isTauriRuntime()) {
      await invoke<boolean>("send_float_set_visible", { visible: false }).catch(() => false);
    }
  }, []);

  const handleClose = useCallback(async () => {
    await hideFloatWindow();
    onClose?.();
  }, [hideFloatWindow, onClose]);

  const enqueuePaths = useCallback(
    async (paths: string[]) => {
      const currentGate = gateRef.current;
      if (!currentGate.authorized || !currentGate.peerId) {
        setIsDragOver(false);
        setErrorMessage(
          currentGate.reason ?? "当前被控会话未授予单向文件上传权限，已禁用拖拽发送"
        );
        return;
      }

      const cleaned = paths.map((p) => p.trim()).filter((p) => p.length > 0);
      if (cleaned.length === 0) return;

      setSubmitting(true);
      setErrorMessage(null);
      setStatusMessage(null);
      try {
        const enqueued = await submitSendFloatDrop(cleaned, currentGate);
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
        const message = formatError(err);
        setErrorMessage(message);
        if (
          isClientLockedError(err) ||
          message.includes("撤权") ||
          message.includes("撤销") ||
          message.includes("未开启文件") ||
          message.includes("未授予")
        ) {
          setLiveSessionState((prev) => ({
            sessionId: prev?.sessionId ?? null,
            peerId: prev?.peerId ?? null,
            peerName: prev?.peerName ?? null,
            activeHostedSession: false,
            fileUploadGranted: false,
            revoked: true,
            revocationReason: message,
          }));
          void hideFloatWindow();
        }
      } finally {
        setSubmitting(false);
      }
    },
    [hideFloatWindow, onEnqueued]
  );

  useEffect(() => {
    if (!isTauriRuntime()) return;

    let cancelled = false;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      try {
        const unlistenDrop = await getCurrentWebview().onDragDropEvent((event) => {
          const payload = event.payload;
          if (!gateRef.current.authorized) {
            setIsDragOver(false);
            if (payload.type === "drop") {
              setErrorMessage(
                gateRef.current.reason ?? "当前被控会话未授予单向文件上传权限，已禁用拖拽发送"
              );
            }
            return;
          }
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
        const unlistenFloatState = await listen<unknown>(SEND_FLOAT_STATE_EVENT, (event) => {
          const parsed = normalizeSendFloatStateEvent(event.payload);
          if (!parsed) return;
          setLiveSessionState(parsed);
          const nextGate = evaluateSendFloatDropGate(parsed, sessionGrant);
          if (!nextGate.authorized) {
            setIsDragOver(false);
            if (parsed.revoked || !parsed.activeHostedSession || !parsed.fileUploadGranted) {
              void hideFloatWindow();
            }
          } else {
            setErrorMessage(null);
          }
        });
        if (cancelled) {
          unlistenFloatState();
        } else {
          unlisteners.push(unlistenFloatState);
        }
      } catch {
        // Ignore listener registration errors during teardown.
      }

      try {
        const unlistenRevoked = await listen<SessionGrantRevokedPayload>(
          SESSION_GRANT_REVOKED_EVENT,
          (event) => {
            const payload = event.payload;
            const current = sessionStateRef.current;
            const matchesSession =
              !current?.sessionId ||
              !payload.session_id ||
              current.sessionId === payload.session_id;
            const matchesPeer =
              !current?.peerId ||
              !payload.target_device_id ||
              current.peerId === payload.target_device_id;
            if (!matchesSession && !matchesPeer) return;

            const reason =
              payload.reason?.trim() || "当前被控会话授权已被撤销，已停用发送浮窗";
            setIsDragOver(false);
            setErrorMessage(reason);
            setLiveSessionState((prev) => ({
              sessionId: prev?.sessionId ?? payload.session_id ?? null,
              peerId: null,
              peerName: prev?.peerName ?? null,
              activeHostedSession: false,
              fileUploadGranted: false,
              revoked: true,
              revocationReason: reason,
            }));
            void hideFloatWindow();
          }
        );
        if (cancelled) {
          unlistenRevoked();
        } else {
          unlisteners.push(unlistenRevoked);
        }
      } catch {
        // Ignore listener registration errors during teardown.
      }

      try {
        const unlistenEnded = await listen<SessionEndedEvent>(
          "linkpulse://session-ended",
          (event) => {
            const current = sessionStateRef.current;
            if (
              current?.sessionId &&
              event.payload.session_id &&
              current.sessionId !== event.payload.session_id
            ) {
              return;
            }
            setIsDragOver(false);
            setLiveSessionState((prev) => ({
              sessionId: null,
              peerId: null,
              peerName: prev?.peerName ?? null,
              activeHostedSession: false,
              fileUploadGranted: false,
              revoked: false,
              revocationReason: event.payload.reason || "当前被控会话已结束",
            }));
            void hideFloatWindow();
          }
        );
        if (cancelled) {
          unlistenEnded();
        } else {
          unlisteners.push(unlistenEnded);
        }
      } catch {
        // Ignore listener registration errors during teardown.
      }

      try {
        const unlistenHostStatus = await listen<HostRuntimeStatus>(
          "linkpulse://host-runtime-status",
          (event) => {
            const st = event.payload;
            if (!st.allow_remote || st.active_sessions <= 0) {
              setIsDragOver(false);
              setLiveSessionState((prev) => ({
                sessionId: null,
                peerId: null,
                peerName: prev?.peerName ?? null,
                activeHostedSession: false,
                fileUploadGranted: false,
                revoked: false,
                revocationReason: "本机当前无活跃被控会话，已关闭发送浮窗",
              }));
              void hideFloatWindow();
            }
          }
        );
        if (cancelled) {
          unlistenHostStatus();
        } else {
          unlisteners.push(unlistenHostStatus);
        }
      } catch {
        // Ignore listener registration errors during teardown.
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
  }, [enqueuePaths, hideFloatWindow, sessionGrant]);

  return (
    <div
      data-testid="send-float-root"
      data-authorized={gate.authorized ? "true" : "false"}
      data-peer-id={gate.peerId ?? ""}
      className="h-screen w-screen select-none p-2"
      style={{ background: "transparent" }}
      onDragOver={(e) => {
        e.preventDefault();
        if (!gate.authorized) {
          setIsDragOver(false);
          return;
        }
        setIsDragOver(true);
      }}
      onDragLeave={() => setIsDragOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setIsDragOver(false);
        if (!gate.authorized) {
          setErrorMessage(
            gate.reason ?? "当前被控会话未授予单向文件上传权限，已禁用拖拽发送"
          );
          return;
        }
        if (!isTauriRuntime()) {
          setErrorMessage("纯浏览器预览模式无法获取系统绝对路径，请在桌面端使用发送浮窗");
        }
      }}
    >
      <div
        className="flex h-full w-full flex-col overflow-hidden rounded-[18px] border transition-colors duration-150"
        style={{
          background: "var(--lp-frosted-light, rgba(255, 255, 255, 0.94))",
          borderColor:
            gate.authorized && isDragOver
              ? "var(--lp-primary-focus, #0071e3)"
              : "var(--lp-hairline, #e0e0e0)",
          backdropFilter: "saturate(180%) blur(20px)",
          WebkitBackdropFilter: "saturate(180%) blur(20px)",
        }}
      >
        <header
          data-tauri-drag-region
          className="flex items-center justify-between border-b px-3.5 py-2.5"
          style={{ borderColor: "var(--lp-divider-soft, #f0f0f0)" }}
        >
          <div className="flex min-w-0 items-center gap-2">
            <span
              className="inline-flex h-5 w-5 items-center justify-center rounded-[6px] text-white"
              style={{
                background: gate.authorized
                  ? "var(--lp-primary, #0066cc)"
                  : "var(--lp-ink-48, #7a7a7a)",
              }}
            >
              <FileUp size={12} strokeWidth={2.2} />
            </span>
            <span className="truncate text-xs font-semibold text-[var(--lp-ink,#1d1d1f)]">
              {gate.authorized ? `发送给 ${resolvedPeerLabel}` : "发送浮窗已停用"}
            </span>
          </div>
          <button
            type="button"
            aria-label="关闭发送浮窗"
            title="隐藏发送浮窗"
            onClick={() => void handleClose()}
            className="inline-flex h-6 w-6 items-center justify-center rounded-full border-0 bg-transparent text-[var(--lp-ink-48,#7a7a7a)] hover:bg-[var(--lp-parchment,#f5f5f7)] hover:text-[var(--lp-ink,#1d1d1f)]"
          >
            <X size={14} />
          </button>
        </header>

        <main className="flex flex-1 flex-col justify-center gap-2 p-3">
          {gate.authorized ? (
            <div
              data-testid="send-float-dropzone"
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
                经 :48191 安全通道定向发送 · 对端 {gate.peerId}
              </p>
            </div>
          ) : (
            <div
              role="alert"
              data-testid="send-float-disabled"
              aria-disabled="true"
              className="flex flex-1 flex-col items-center justify-center rounded-xl border px-3 py-3 text-center"
              style={{
                borderColor: "rgba(199, 49, 41, 0.3)",
                background: "rgba(199, 49, 41, 0.06)",
                color: "var(--red, #c73129)",
              }}
            >
              <ShieldAlert size={20} strokeWidth={1.9} />
              <p className="mt-1.5 text-xs font-medium leading-snug">
                {gate.reason}
              </p>
            </div>
          )}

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

          {!errorMessage && gate.authorized && statusMessage && (
            <div
              role="status"
              className="flex items-center gap-1.5 truncate text-[11px]"
              style={{ color: "var(--green, #21934c)" }}
            >
              <CheckCircle2 size={13} className="shrink-0" />
              <span className="truncate">{statusMessage}</span>
            </div>
          )}

          {gate.authorized && recentItems.length > 0 && (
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
