import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { Input, Switch, useToast } from "@pikoloo/darwin-ui";
import { Popover, PopoverContent, PopoverTrigger } from "../UuPopup";
import { motion } from "motion/react";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronUp,
  Eye,
  FolderSync,
  Lock,
  Maximize,
  Monitor,
  MoreHorizontal,
  MousePointer2,
  Network,
  Pencil,
  PictureInPicture2,
  PlusCircle,
  Power,
  RefreshCw,
  RotateCcw,
  Send,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Volume2,
  VolumeX,
} from "lucide-react";
import {
  isTauriBridgeError,
  tauriBridge,
  type DesktopBridge,
} from "../../lib/tauriBridge";
import type {
  HostCapabilities,
  NativeSessionDescriptor,
  PortForwardRule,
  SessionGrant,
  TerminalSessionInfo,
} from "../../types";
import { DesktopScene } from "../DesktopScene";
import { CopyButton, IconButton, Mark, qualities, Segment, Sheet } from "../OsIcon";
import { capabilitiesGate, desktopStore, useDesktopStore, type DesktopStore } from "../store";
import type {
  AppNavActions,
  FeatureGate,
  MockDevice,
  SessionGrantLike,
} from "../types";

// ---------------------------------------------------------------------------
// Shared Types & Runtime Helpers
// ---------------------------------------------------------------------------

export interface ToolPageBaseProps {
  device: MockDevice;
  nav: AppNavActions;
  store?: DesktopStore;
  bridge?: DesktopBridge;
  hostCapabilities?: HostCapabilities | null;
  sessionGrant?: SessionGrantLike | null;
}

export interface RemoteSessionPageProps extends ToolPageBaseProps {
  viewOnly?: boolean;
}

export interface PortForwardingPageProps extends ToolPageBaseProps {
  initialRules?: PortForwardRule[];
}

export type TerminalPageProps = ToolPageBaseProps;

export const DEFAULT_PORT_FORWARD_BIND = "127.0.0.1" as const;

export const TERMINAL_EVENT_NAMES = [
  "linkpulse://terminal-event",
  "linkpulse://terminal-output",
  "linkpulse://terminal-exited",
  "linkpulse://terminal-error",
] as const;

export const PORT_FORWARD_EVENT_NAMES = [
  "linkpulse://port-forward-event",
  "linkpulse://port-forward-stats",
  "linkpulse://port-forward-updated",
] as const;

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_TERMINAL_BUFFER_CHARS = 200_000;

function formatErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "操作失败，请稍后重试";
}

function generateClientUuid(prefix: string): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

function resolveEffectiveGrant(
  deviceId: string,
  snapshotGrant: SessionGrant | null,
  overrideGrant?: SessionGrantLike | null
): SessionGrantLike | null {
  if (overrideGrant !== undefined) return overrideGrant;
  if (!snapshotGrant) return null;
  if (
    snapshotGrant.target_device_id &&
    deviceId &&
    snapshotGrant.target_device_id !== deviceId
  ) {
    return null;
  }
  return snapshotGrant;
}

function formatSessionTimestamp(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}`;
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

// ---------------------------------------------------------------------------
// UTF-8 Base64 Codec & Terminal Stream Helpers
// ---------------------------------------------------------------------------

export function encodeUtf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length === 0) return "";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const b2 = hasB2 ? bytes[i + 2] : 0;

    out += BASE64_ALPHABET[(b0 >> 2) & 0x3f];
    out += BASE64_ALPHABET[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0f)];
    out += hasB1 ? BASE64_ALPHABET[((b1 & 0x0f) << 2) | ((b2 >> 6) & 0x03)] : "=";
    out += hasB2 ? BASE64_ALPHABET[b2 & 0x3f] : "=";
  }
  return out;
}

export function decodeBase64ToUtf8(base64: string): string {
  const cleaned = base64.replace(/[\r\n\s]/g, "");
  if (cleaned.length === 0) return "";
  const normalized = cleaned.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new Error("无效的 Base64 终端数据长度");
  }
  const padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);

  const bytes: number[] = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = padded[i];
    const c1 = padded[i + 1];
    const c2 = padded[i + 2];
    const c3 = padded[i + 3];
    const v0 = BASE64_ALPHABET.indexOf(c0);
    const v1 = BASE64_ALPHABET.indexOf(c1);
    const v2 = c2 === "=" ? 0 : BASE64_ALPHABET.indexOf(c2);
    const v3 = c3 === "=" ? 0 : BASE64_ALPHABET.indexOf(c3);
    if (v0 < 0 || v1 < 0 || (c2 !== "=" && v2 < 0) || (c3 !== "=" && v3 < 0)) {
      throw new Error("无效的 Base64 终端数据字符");
    }
    bytes.push(((v0 << 2) | (v1 >> 4)) & 0xff);
    if (c2 !== "=") {
      bytes.push((((v1 & 0x0f) << 4) | (v2 >> 2)) & 0xff);
    }
    if (c3 !== "=") {
      bytes.push((((v2 & 0x03) << 6) | v3) & 0xff);
    }
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
}

export function stripAnsiSequences(text: string): string {
  // Strip CSI, OSC, and single-char ESC control sequences while preserving UTF-8 text and newlines.
  return text
    .replace(/\r\n/g, "\n")
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\u001b[@-Z\\-_]/g, "");
}

export function clampTerminalDimensions(
  cols: number,
  rows: number
): { cols: number; rows: number } {
  const safeCols = Number.isFinite(cols) ? Math.round(cols) : 100;
  const safeRows = Number.isFinite(rows) ? Math.round(rows) : 30;
  return {
    cols: Math.min(320, Math.max(40, safeCols)),
    rows: Math.min(120, Math.max(12, safeRows)),
  };
}

export type TerminalStreamEvent =
  | { kind: "output"; terminal_id: string; data_b64: string }
  | { kind: "exited"; terminal_id: string; exit_code: number | null; reason: string | null }
  | { kind: "error"; terminal_id: string; message: string };

export function normalizeTerminalEventPayload(
  eventName: string,
  payload: unknown
): TerminalStreamEvent | null {
  if (!payload || typeof payload !== "object") return null;
  const rec = payload as Record<string, unknown>;
  const terminalId = typeof rec.terminal_id === "string" ? rec.terminal_id.trim() : "";
  if (!terminalId) return null;

  const op =
    typeof rec.op === "string"
      ? rec.op.toLowerCase()
      : typeof rec.kind === "string"
        ? rec.kind.toLowerCase()
        : typeof rec.event === "string"
          ? rec.event.toLowerCase()
          : "";

  if (
    op === "output" ||
    (eventName === "linkpulse://terminal-output" && typeof rec.data_b64 === "string")
  ) {
    if (typeof rec.data_b64 !== "string") return null;
    return { kind: "output", terminal_id: terminalId, data_b64: rec.data_b64 };
  }

  if (op === "exited" || op === "exit" || eventName === "linkpulse://terminal-exited") {
    const exitCode =
      typeof rec.exit_code === "number" && Number.isFinite(rec.exit_code)
        ? rec.exit_code
        : null;
    const reason = typeof rec.reason === "string" && rec.reason.trim() ? rec.reason : null;
    return { kind: "exited", terminal_id: terminalId, exit_code: exitCode, reason };
  }

  if (op === "error" || eventName === "linkpulse://terminal-error") {
    const message =
      typeof rec.message === "string" && rec.message.trim()
        ? rec.message
        : "远端终端发生异常";
    return { kind: "error", terminal_id: terminalId, message };
  }

  return null;
}

export type TerminalConnectionState =
  | "preview_unsupported"
  | "gated"
  | "idle"
  | "connecting"
  | "connected"
  | "exited"
  | "disconnected"
  | "revoked"
  | "error";

export type TerminalGateResult =
  | {
      allowed: true;
      status: "ready";
      reason: null;
      independentOfVideo: true;
    }
  | {
      allowed: false;
      status: "preview_unsupported" | "gated" | "revoked";
      reason: string;
      independentOfVideo: true;
    };

export function resolveTerminalGate(
  isTauri: boolean,
  hostCaps: HostCapabilities | null | undefined,
  grant: SessionGrantLike | null | undefined,
  nowMs?: number
): TerminalGateResult {
  if (!isTauri) {
    return {
      allowed: false,
      status: "preview_unsupported",
      reason: "纯浏览器预览模式无法创建远端 PTY 终端，请在 Tauri 桌面客户端中运行",
      independentOfVideo: true,
    };
  }
  const gate = capabilitiesGate(hostCaps, grant, nowMs !== undefined ? { nowMs } : undefined)
    .terminal;
  if (!gate.enabled) {
    const isRevoked = Boolean(grant?.revoked) || Boolean(gate.reason?.includes("已被撤销"));
    return {
      allowed: false,
      status: isRevoked ? "revoked" : "gated",
      reason: gate.reason ?? "当前不可使用远端终端",
      independentOfVideo: true,
    };
  }
  return {
    allowed: true,
    status: "ready",
    reason: null,
    independentOfVideo: true,
  };
}

export async function openTerminalSessionAction(
  bridge: DesktopBridge,
  targetDeviceId: string,
  cols: number,
  rows: number,
  gate: TerminalGateResult
): Promise<TerminalSessionInfo> {
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const safe = clampTerminalDimensions(cols, rows);
  return bridge.terminalOpen({
    target_device_id: targetDeviceId,
    cols: safe.cols,
    rows: safe.rows,
  });
}

export async function resizeTerminalSessionAction(
  bridge: DesktopBridge,
  terminalId: string,
  cols: number,
  rows: number
): Promise<{ cols: number; rows: number }> {
  const safe = clampTerminalDimensions(cols, rows);
  await bridge.terminalResize(terminalId, safe.cols, safe.rows);
  return safe;
}

export async function closeTerminalSessionAction(
  bridge: DesktopBridge,
  terminalId: string
): Promise<void> {
  await bridge.terminalClose(terminalId);
}

export async function sendTerminalCommand(
  bridge: DesktopBridge,
  terminalId: string,
  text: string,
  os: MockDevice["os"]
): Promise<string> {
  const newline = os === "windows" ? "\r\n" : "\n";
  const dataB64 = encodeUtf8ToBase64(`${text}${newline}`);
  await bridge.terminalWrite(terminalId, dataB64);
  return dataB64;
}

// ---------------------------------------------------------------------------
// Port Forwarding Validation & Actions (Strict 127.0.0.1 Loopback Lock)
// ---------------------------------------------------------------------------

export interface PortForwardDraft {
  id?: string;
  name: string;
  localBind?: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  enabled?: boolean;
}

export function formatLocalForwardAddress(
  rule: Pick<PortForwardRule, "local_bind" | "local_port">
): string {
  const bind = rule.local_bind?.trim() || DEFAULT_PORT_FORWARD_BIND;
  return `${bind}:${rule.local_port}`;
}

export function validatePortForwardDraft(
  draft: PortForwardDraft,
  existingRules: readonly PortForwardRule[]
): { ok: true; rule: PortForwardRule } | { ok: false; error: string } {
  const rawBind = draft.localBind?.trim();
  if (rawBind && rawBind !== DEFAULT_PORT_FORWARD_BIND) {
    return {
      ok: false,
      error: "为防止误暴露公网，本地监听地址已锁定为 127.0.0.1",
    };
  }

  const name = draft.name.trim();
  if (!name || name.length > 40) {
    return { ok: false, error: "请输入 1–40 个字符的规则名称" };
  }

  const remoteHost = draft.remoteHost.trim();
  if (!remoteHost || /\s/.test(remoteHost) || remoteHost.length > 100) {
    return { ok: false, error: "目标主机地址无效，请检查后重试" };
  }

  const localPort = Number(draft.localPort);
  const remotePort = Number(draft.remotePort);
  if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) {
    return { ok: false, error: "本地端口必须为 1–65535 之间的整数" };
  }
  if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
    return { ok: false, error: "目标端口必须为 1–65535 之间的整数" };
  }

  const duplicate = existingRules.some(
    (item) => item.local_port === localPort && item.id !== draft.id
  );
  if (duplicate) {
    return { ok: false, error: `本地端口 ${localPort} 已被其他映射规则占用` };
  }

  return {
    ok: true,
    rule: {
      id: draft.id ?? generateClientUuid("pf"),
      name,
      local_bind: DEFAULT_PORT_FORWARD_BIND,
      local_port: localPort,
      remote_host: remoteHost,
      remote_port: remotePort,
      enabled: draft.enabled ?? true,
      active_connections: 0,
      bytes_tx: 0,
      bytes_rx: 0,
    },
  };
}

export async function upsertPortForwardRuleAction(
  bridge: DesktopBridge,
  targetDeviceId: string,
  draft: PortForwardDraft,
  existingRules: readonly PortForwardRule[],
  gate: FeatureGate
): Promise<PortForwardRule> {
  if (!gate.enabled) {
    throw new Error(gate.reason ?? "当前会话未授予端口映射权限");
  }
  const validated = validatePortForwardDraft(draft, existingRules);
  if (!validated.ok) {
    throw new Error(validated.error);
  }
  return bridge.portForwardUpsert(targetDeviceId, {
    ...validated.rule,
    local_bind: DEFAULT_PORT_FORWARD_BIND,
  });
}

export async function togglePortForwardRuleAction(
  bridge: DesktopBridge,
  targetDeviceId: string,
  rule: PortForwardRule,
  enabled: boolean,
  gate: FeatureGate
): Promise<PortForwardRule> {
  if (!gate.enabled) {
    throw new Error(gate.reason ?? "当前会话未授予端口映射权限");
  }
  return bridge.portForwardUpsert(targetDeviceId, {
    ...rule,
    local_bind: DEFAULT_PORT_FORWARD_BIND,
    enabled,
  });
}

export async function removePortForwardRuleAction(
  bridge: DesktopBridge,
  targetDeviceId: string,
  ruleId: string,
  gate: FeatureGate
): Promise<void> {
  if (!gate.enabled) {
    throw new Error(gate.reason ?? "当前会话未授予端口映射权限");
  }
  await bridge.portForwardRemove(targetDeviceId, ruleId);
}

// ---------------------------------------------------------------------------
// RemoteSessionPage Red-Line Helpers
// ---------------------------------------------------------------------------

/**
 * Architectural red line: Tauri desktop runtime renders remote video exclusively
 * inside the pure native GPU window (`linkpulse-player-native`) and NEVER induces
 * WebView video simulation via `DesktopScene`.
 */
export function shouldRenderWebViewSessionPreview(isTauri: boolean): boolean {
  return !isTauri;
}

export async function sendRemoteSasAction(
  bridge: DesktopBridge,
  gate: FeatureGate,
  viewOnly: boolean
): Promise<void> {
  if (viewOnly) {
    throw new Error("当前为仅观看模式，已禁用发送 Ctrl+Alt+Del");
  }
  if (!gate.enabled) {
    throw new Error(gate.reason ?? "当前会话不支持发送 Ctrl+Alt+Del");
  }
  await bridge.sendHostSas();
}

function formatNativeBackendLabel(
  backend: NativeSessionDescriptor["backend"] | undefined
): string {
  switch (backend) {
    case "windows_d3d11_hardware":
      return "Windows D3D11 硬件解码原生窗口";
    case "macos_metal_video_toolbox":
      return "macOS Metal + VideoToolbox 原生窗口";
    case "headless_prototype":
      return "无头原型后端";
    default:
      return "未建立原生视频会话";
  }
}

// ---------------------------------------------------------------------------
// RemoteSessionPage (Tauri Native Control Summary + Browser-Only Preview)
// ---------------------------------------------------------------------------

function Ink() {
  const ref = useRef<HTMLCanvasElement>(null);
  const [color, setColor] = useState("#ff544d");
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    canvas.width = canvas.clientWidth;
    canvas.height = canvas.clientHeight;
  }, []);
  return (
    <>
      <canvas
        className="absolute inset-0 w-full h-full cursor-crosshair"
        ref={ref}
        onPointerDown={(e) => {
          const ctx = e.currentTarget.getContext("2d");
          if (!ctx) return;
          ctx.strokeStyle = color;
          ctx.lineWidth = 3;
          ctx.lineCap = "round";
          ctx.beginPath();
          ctx.moveTo(e.nativeEvent.offsetX, e.nativeEvent.offsetY);
        }}
        onPointerMove={(e) => {
          if (e.buttons !== 1) return;
          const ctx = e.currentTarget.getContext("2d");
          if (!ctx) return;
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
        <button
          onClick={() => {
            const canvas = ref.current;
            canvas?.getContext("2d")?.clearRect(0, 0, window.innerWidth, window.innerHeight);
          }}
        >
          清除
        </button>
      </div>
    </>
  );
}

export function RemoteSessionPage({
  device: d,
  nav,
  viewOnly,
  store = desktopStore,
  bridge = tauriBridge,
  hostCapabilities,
  sessionGrant,
}: RemoteSessionPageProps) {
  const snapshot = useDesktopStore(store);
  const isTauri = bridge.isTauriRuntime();
  const renderWebViewPreview = shouldRenderWebViewSessionPreview(isTauri);
  const r = nav.route;
  const activeSession =
    snapshot.activeSession && snapshot.activeSession.target_device_id === d.id
      ? snapshot.activeSession
      : null;
  const effectiveViewOnly = Boolean(viewOnly ?? activeSession?.view_only);

  const [watch, setWatch] = useState(effectiveViewOnly);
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
  const [sendingSas, setSendingSas] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const { showToast } = useToast();

  const resolvedHostCaps =
    hostCapabilities !== undefined
      ? hostCapabilities
      : snapshot.hostRuntimeStatus?.capabilities ?? null;
  const resolvedGrant = resolveEffectiveGrant(d.id, snapshot.activeGrant, sessionGrant);
  const gates = useMemo(
    () => capabilitiesGate(resolvedHostCaps, resolvedGrant),
    [resolvedHostCaps, resolvedGrant]
  );

  const quality = d.quality ?? "均衡";

  const leave = useCallback(async () => {
    setDisconnecting(true);
    setActionError(null);
    try {
      if (typeof document !== "undefined" && document.fullscreenElement) {
        await document.exitFullscreen().catch(() => {});
      }
      await store.stopSession();
    } catch (err) {
      showToast(formatErrorMessage(err), { type: "warning" });
    } finally {
      setDisconnecting(false);
      nav.navigate((r.kind === "session" && r.source) || { kind: "device", deviceId: d.id });
    }
  }, [d.id, nav, r, showToast, store]);

  const openTool = useCallback(
    (kind: "terminal" | "port-forwarding" | "file-transfer") => {
      const source =
        r.kind === "session"
          ? { ...r, viewOnly: isTauri ? effectiveViewOnly : watch }
          : { kind: "device" as const, deviceId: d.id };
      nav.navigate({ kind, deviceId: d.id, source });
    },
    [d.id, effectiveViewOnly, isTauri, nav, r, watch]
  );

  const triggerSendSas = useCallback(async () => {
    setSendingSas(true);
    setActionError(null);
    try {
      const sasGate: FeatureGate = isTauri
        ? gates.sendSas
        : resolvedHostCaps || resolvedGrant
          ? gates.sendSas
          : { enabled: true, reason: null };
      await sendRemoteSasAction(bridge, sasGate, isTauri ? effectiveViewOnly : watch);
      showToast("已向被控端发送 Ctrl+Alt+Del", { type: "info" });
    } catch (err) {
      const msg = formatErrorMessage(err);
      setActionError(msg);
      showToast(msg, { type: "error" });
    } finally {
      setSendingSas(false);
    }
  }, [
    bridge,
    effectiveViewOnly,
    gates.sendSas,
    isTauri,
    resolvedGrant,
    resolvedHostCaps,
    showToast,
    watch,
  ]);

  const fullscreen = useCallback(async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await document.documentElement.requestFullscreen();
    } catch {
      showToast("当前窗口不支持全屏", { type: "warning" });
    }
  }, [showToast]);

  useEffect(() => {
    if (!renderWebViewPreview) return;
    const commands: Record<string, () => void> = {
      "mouse-lock": () => setLocked((v) => !v),
      "privacy-off": () => setPrivacy(false),
      "prev-screen": () => setScreen((s) => 3 - s),
      "next-screen": () => setScreen((s) => 3 - s),
      fullscreen: () => void fullscreen(),
      "floating-ball": () => setBall((v) => !v),
      "mini-window": () => setMini((v) => !v),
      "view-control": () => setWatch((v) => !v),
      toolbar: () => setToolbar((v) => !v),
      annotation: () => setInk((v) => !v),
      cad: () => void triggerSendSas(),
    };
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
  }, [
    fullscreen,
    nav.prefs.localKeys,
    nav.prefs.shortcuts,
    renderWebViewPreview,
    triggerSendSas,
    watch,
  ]);

  // STRICT ARCHITECTURAL RED LINE:
  // In Tauri desktop runtime, render ONLY the native GPU session control summary.
  // Never mount WebView DesktopScene video simulation.
  if (!renderWebViewPreview) {
    const sasDisabled = sendingSas || effectiveViewOnly || !gates.sendSas.enabled;
    const sasHint = effectiveViewOnly
      ? "当前为仅观看模式，已禁用发送 Ctrl+Alt+Del"
      : gates.sendSas.reason;
    const quickTools: Array<{
      kind: "terminal" | "port-forwarding" | "file-transfer";
      label: string;
      desc: string;
      icon: typeof Terminal;
      gate: FeatureGate;
    }> = [
      {
        kind: "terminal",
        label: "远程终端",
        desc: "独立 PTY 命令行，无需视频流",
        icon: Terminal,
        gate: gates.terminal,
      },
      {
        kind: "port-forwarding",
        label: "端口映射",
        desc: "锁定 127.0.0.1 回环 TCP 转发",
        icon: Network,
        gate: gates.portMapping,
      },
      {
        kind: "file-transfer",
        label: "文件传输",
        desc: "双栏目录浏览与统一传输队列",
        icon: FolderSync,
        gate: gates.fileTransfer,
      },
    ];
    const isConnected = Boolean(activeSession) || d.online;

    return (
      <div
        className="uu-tool-window h-full overflow-y-auto bg-[#f7f8fa] text-[#1f2329] px-6 py-5"
        data-testid="native-session-summary"
      >
        <div className="max-w-[760px] mx-auto">
          <div className="uu-tool-header flex items-center justify-between gap-3 flex-wrap mb-5">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                className="uu-btn inline-flex items-center gap-1.5 h-8 px-3 rounded-md border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                onClick={() =>
                  nav.navigate(
                    (r.kind === "session" && r.source) || { kind: "device", deviceId: d.id }
                  )
                }
              >
                <ArrowLeft size={14} />
                <span>返回设备页</span>
              </button>
              <div className="min-w-0">
                <h1 className="text-[18px] font-bold text-[#1f2329] truncate">
                  {d.name} · 原生会话控制摘要
                </h1>
                <p className="text-[12px] text-[#8f959e] mt-0.5">
                  远程画面由原生 GPU 窗口独立渲染（WebView 绝不渲染远程视频帧）
                </p>
              </div>
            </div>
            <span className="inline-flex items-center gap-1.5 text-[12.5px] text-[#555c68] shrink-0">
              <span
                className="w-2 h-2 rounded-full"
                style={{ background: isConnected ? "#22c55e" : "#b8bec8" }}
              />
              {activeSession
                ? effectiveViewOnly
                  ? "原生窗口运行中 · 仅观看"
                  : "原生窗口运行中 · 完整控制"
                : d.online
                  ? "设备在线 · 独立控制摘要"
                  : "设备离线"}
            </span>
          </div>

          {actionError && (
            <div
              role="alert"
              className="mb-4 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-4 py-2.5 text-[12px] text-[#dc2626] flex items-center gap-2"
            >
              <ShieldAlert size={14} />
              <span>{actionError}</span>
            </div>
          )}

          {/* Native Session Summary Card */}
          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg divide-y divide-[#eef0f4] mb-4">
            <div className="px-5 py-3.5 flex items-center justify-between gap-4 text-[13px]">
              <span className="text-[#555c68]">渲染通道</span>
              <span className="mono text-[#1f2329]">
                {formatNativeBackendLabel(activeSession?.backend)}
              </span>
            </div>
            <div className="px-5 py-3.5 flex items-center justify-between gap-4 text-[13px]">
              <span className="text-[#555c68]">会话标识</span>
              <span className="mono text-[#1f2329]">
                {activeSession?.session_id ?? "当前无活动视频会话"}
              </span>
            </div>
            <div className="px-5 py-3.5 flex items-center justify-between gap-4 text-[13px]">
              <span className="text-[#555c68]">控制模式</span>
              <span className="text-[#1f2329]">
                {effectiveViewOnly ? "仅观看模式" : "完整键鼠控制"} · 画质 {quality}
                {activeSession?.virtual_display ? " · 独立虚拟屏" : ""}
              </span>
            </div>
            <div className="px-5 py-3.5 flex items-center justify-between gap-4 text-[13px]">
              <span className="text-[#555c68]">目标主机</span>
              <span className="mono text-[#1f2329]">
                {d.systemVersion}
                {d.ip ? ` · ${d.ip}` : ""}
              </span>
            </div>
          </div>

          {/* Native Session Actions Card */}
          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-5 py-3.5 mb-5 flex items-center justify-between flex-wrap gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                className="uu-btn inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
                disabled={sasDisabled}
                title={sasHint ?? "向被控端发送 Ctrl+Alt+Del 安全注意序列"}
                onClick={() => void triggerSendSas()}
              >
                <Shield size={14} />
                <span>{sendingSas ? "正在发送…" : "发送 Ctrl+Alt+Del"}</span>
              </button>
              <button
                type="button"
                className="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md border border-[#fecaca] bg-[#fef2f2] text-[12.5px] font-medium text-[#dc2626] hover:bg-[#fee2e2]"
                disabled={disconnecting}
                onClick={() => void leave()}
              >
                <Power size={14} />
                <span>{disconnecting ? "正在断开…" : "断开连接"}</span>
              </button>
            </div>
            {sasHint && <span className="text-[12px] text-[#8f959e]">{sasHint}</span>}
          </div>

          {/* Standalone Tool Shortcuts */}
          <div className="flex items-center justify-between mb-2.5">
            <h2 className="text-[14px] font-semibold text-[#1f2329]">独立工具窗口</h2>
            <span className="text-[12px] text-[#8f959e]">独立于视频流运行，权限由被控端实时门控</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {quickTools.map(({ kind, label, desc, icon: Icon, gate }) => (
              <button
                key={kind}
                type="button"
                className="uu-card bg-white border border-[#e5e7ec] rounded-lg p-4 text-left flex flex-col gap-1.5 hover:border-[#266eff] hover:bg-[#fafcff] transition-colors"
                onClick={() => openTool(kind)}
              >
                <div className="flex items-center justify-between w-full gap-2">
                  <span className="inline-flex items-center gap-2 text-[13.5px] font-semibold text-[#1f2329]">
                    <Icon size={15} className="text-[#266eff]" />
                    {label}
                  </span>
                  <span className="inline-flex items-center gap-1 text-[11.5px] text-[#555c68]">
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{ background: gate.enabled ? "#22c55e" : "#b8bec8" }}
                    />
                    {gate.enabled ? "可用" : "受限"}
                  </span>
                </div>
                <span className="text-[12px] text-[#8f959e]">{desc}</span>
                {!gate.enabled && gate.reason && (
                  <span className="text-[11.5px] text-[#dc2626] mt-0.5">{gate.reason}</span>
                )}
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  }

  // Pure browser design preview mode (explicitly marked; never used in Tauri desktop runtime)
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
      <button onClick={() => openTool("terminal")}>
        <Terminal />
        远程终端
      </button>
      <button onClick={() => openTool("file-transfer")}>
        <FolderSync />
        文件传输
      </button>
      <button onClick={() => openTool("port-forwarding")}>
        <Network />
        端口映射
      </button>
      {d.os === "windows" && (
        <button disabled={watch || sendingSas} onClick={() => void triggerSendSas()}>
          Ctrl + Alt + Delete
        </button>
      )}
      <button className="error" disabled={disconnecting} onClick={() => void leave()}>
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
        <button onClick={() => void leave()} title="断开并返回">
          <ArrowLeft size={15} />
          <b className="truncate">{d.name}</b>
        </button>
        <span>
          浏览器设计预览 · {watch ? "仅观看" : "控制中"} ·{" "}
          {screen === 2 && d.virtual ? "虚拟屏" : "屏幕 " + screen}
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
                    onChange={(q) => nav.updateDevice(d.id, { quality: q })}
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
            <IconButton
              icon={Eye}
              title="观看模式"
              active={watch}
              onClick={() => setWatch(!watch)}
            />
            <IconButton icon={Pencil} title="批注" active={ink} onClick={() => setInk(!ink)} />
            <IconButton icon={Maximize} title="切换全屏" onClick={() => void fullscreen()} />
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
            <button
              onClick={() => void leave()}
              disabled={disconnecting}
              title="断开连接"
              className="hang"
            >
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
              预览态 · {fps} FPS · {quality}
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

// ---------------------------------------------------------------------------
// PortForwardingPage (1:1 UU Remote Standalone Sub-Window — ZERO VIP Banner)
// ---------------------------------------------------------------------------

export function PortForwardingPage({
  device,
  store = desktopStore,
  bridge = tauriBridge,
  hostCapabilities,
  sessionGrant,
  initialRules,
}: PortForwardingPageProps) {
  const snapshot = useDesktopStore(store);
  const isTauri = bridge.isTauriRuntime();
  const { showToast } = useToast();

  const [rules, setRules] = useState<PortForwardRule[]>(initialRules ?? []);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<PortForwardRule | null>(null);
  const [formError, setFormError] = useState("");
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [rpcBlocked, setRpcBlocked] = useState(false);
  const [removeTarget, setRemoveTarget] = useState<PortForwardRule>();

  const resolvedHostCaps =
    hostCapabilities !== undefined
      ? hostCapabilities
      : snapshot.hostRuntimeStatus?.capabilities ?? null;
  const resolvedGrant = resolveEffectiveGrant(device.id, snapshot.activeGrant, sessionGrant);
  const strictGate = useMemo(
    () => capabilitiesGate(resolvedHostCaps, resolvedGrant).portMapping,
    [resolvedHostCaps, resolvedGrant]
  );

  // In Tauri runtime, always enforce strict capabilitiesGate; in browser preview,
  // enforce explicit capabilities/grant denials if supplied, otherwise permit local preview rules.
  const effectiveGate: FeatureGate = useMemo(() => {
    if (isTauri) return strictGate;
    if (hostCapabilities !== undefined || sessionGrant !== undefined) {
      return strictGate;
    }
    return { enabled: true, reason: null };
  }, [hostCapabilities, isTauri, sessionGrant, strictGate]);

  const disconnectedReason =
    !device.online
      ? "目标设备当前离线，端口映射已暂停"
      : snapshot.connection?.stage === "ended" && snapshot.connection.targetDeviceId === device.id
        ? snapshot.connection.message || "远端连接已断开，所有本地监听已回收"
        : null;

  const canMutate = effectiveGate.enabled && !disconnectedReason;
  const isConnected = device.online && effectiveGate.enabled && !disconnectedReason;

  const loadRules = useCallback(
    async (silent = false) => {
      if (!effectiveGate.enabled) return;
      if (!silent) setLoading(true);
      try {
        const fetched = await bridge.portForwardList(device.id);
        setRules(
          fetched.map((r) => ({
            ...r,
            local_bind: r.local_bind || DEFAULT_PORT_FORWARD_BIND,
          }))
        );
        setBannerError(null);
        setRpcBlocked(false);
      } catch (err) {
        const msg = formatErrorMessage(err);
        setBannerError(msg);
        if (
          isTauriBridgeError(err) &&
          (err.code === "command_unavailable" ||
            err.code === "unauthorized" ||
            err.code === "revoked")
        ) {
          setRpcBlocked(true);
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [bridge, device.id, effectiveGate.enabled]
  );

  useEffect(() => {
    setRemoveTarget(undefined);
    setModalOpen(false);
    setEditingRule(null);
    setBannerError(null);
    setRpcBlocked(false);
  }, [device.id]);

  useEffect(() => {
    if (initialRules !== undefined) return;
    if (!effectiveGate.enabled) {
      setBannerError(null);
      return;
    }
    void loadRules(false);
  }, [effectiveGate.enabled, initialRules, loadRules]);

  // Subscribe to real Tauri port-forward stats/rule push events.
  useEffect(() => {
    if (!isTauri) return;
    let cancelled = false;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      const settled = await Promise.allSettled(
        PORT_FORWARD_EVENT_NAMES.map((eventName) =>
          listen<unknown>(eventName, (evt) => {
            if (cancelled) return;
            const payload = evt.payload;
            if (!payload || typeof payload !== "object") return;
            const rec = payload as Record<string, unknown>;
            if (Array.isArray(rec.rules)) {
              setRules(rec.rules as PortForwardRule[]);
              return;
            }
            if (typeof rec.rule_id === "string") {
              setRules((prev) =>
                prev.map((item) =>
                  item.id === rec.rule_id
                    ? {
                        ...item,
                        active_connections:
                          typeof rec.active_connections === "number"
                            ? rec.active_connections
                            : item.active_connections,
                        bytes_tx:
                          typeof rec.bytes_tx === "number" ? rec.bytes_tx : item.bytes_tx,
                        bytes_rx:
                          typeof rec.bytes_rx === "number" ? rec.bytes_rx : item.bytes_rx,
                      }
                    : item
                )
              );
            }
          })
        )
      );
      for (const res of settled) {
        if (res.status === "fulfilled") {
          if (cancelled) {
            res.value();
          } else {
            unlisteners.push(res.value);
          }
        }
      }
    };
    void setup();

    return () => {
      cancelled = true;
      for (const fn of unlisteners) {
        try {
          fn();
        } catch {
          // Ignore already removed listener.
        }
      }
    };
  }, [isTauri]);

  // Gentle stats sync in Tauri runtime when rules are active and backend is reachable.
  const hasEnabledRules = rules.some((r) => r.enabled);
  useEffect(() => {
    if (!isTauri || !effectiveGate.enabled || rpcBlocked || !hasEnabledRules) return;
    const timer = window.setInterval(() => {
      void loadRules(true);
    }, 4000);
    return () => window.clearInterval(timer);
  }, [effectiveGate.enabled, hasEnabledRules, isTauri, loadRules, rpcBlocked]);

  function openAddModal() {
    setEditingRule(null);
    setFormError("");
    setModalOpen(true);
  }

  function openEditModal(rule: PortForwardRule) {
    setEditingRule(rule);
    setFormError("");
    setModalOpen(true);
  }

  function closeFormModal() {
    setModalOpen(false);
    setEditingRule(null);
    setFormError("");
  }

  async function handleRuleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const draft: PortForwardDraft = {
      id: editingRule?.id,
      name: String(data.get("name") ?? ""),
      localBind: DEFAULT_PORT_FORWARD_BIND,
      localPort: Number(data.get("localPort")),
      remoteHost: String(data.get("host") ?? ""),
      remotePort: Number(data.get("targetPort")),
      enabled: editingRule ? editingRule.enabled : true,
    };
    setSubmitting(true);
    setFormError("");
    try {
      const saved = await upsertPortForwardRuleAction(
        bridge,
        device.id,
        draft,
        rules,
        effectiveGate
      );
      setRules((prev) =>
        editingRule
          ? prev.map((item) => (item.id === saved.id ? saved : item))
          : [...prev.filter((item) => item.id !== saved.id), saved]
      );
      closeFormModal();
      setBannerError(null);
      showToast(
        editingRule
          ? `已更新映射 ${formatLocalForwardAddress(saved)}`
          : `已启用映射 ${formatLocalForwardAddress(saved)}`,
        { type: "info" }
      );
    } catch (err) {
      setFormError(formatErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleToggle(rule: PortForwardRule, enabled: boolean) {
    try {
      const updated = await togglePortForwardRuleAction(
        bridge,
        device.id,
        rule,
        enabled,
        effectiveGate
      );
      setRules((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setBannerError(null);
    } catch (err) {
      const msg = formatErrorMessage(err);
      setBannerError(msg);
      showToast(msg, { type: "error" });
    }
  }

  async function handleConfirmRemove() {
    if (!removeTarget) return;
    setSubmitting(true);
    try {
      await removePortForwardRuleAction(bridge, device.id, removeTarget.id, effectiveGate);
      setRules((prev) => prev.filter((item) => item.id !== removeTarget.id));
      setRemoveTarget(undefined);
      setBannerError(null);
      showToast("已删除端口映射规则", { type: "info" });
    } catch (err) {
      const msg = formatErrorMessage(err);
      setBannerError(msg);
      showToast(msg, { type: "error" });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="uu-tool-window h-full min-h-0 flex flex-col bg-[#f7f8fa] text-[#1f2329] px-6 py-5 overflow-hidden">
      {/* Clean UU Header: Device Name + Green Connection Dot */}
      <div className="uu-tool-header flex items-center justify-between gap-3 mb-4 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <h1 className="text-[20px] font-bold tracking-tight text-[#1f2329] truncate">
            {device.name}
          </h1>
          <span className="inline-flex items-center gap-1.5 text-[12.5px] text-[#555c68] shrink-0">
            <span
              className="w-2 h-2 rounded-full"
              style={{ background: isConnected ? "#22c55e" : "#b8bec8" }}
            />
            {isConnected ? "已连接" : !effectiveGate.enabled ? "权限受限" : "未连接"}
          </span>
        </div>
        <span className="inline-flex items-center gap-1 text-[11.5px] text-[#8f959e] mono shrink-0">
          <Lock size={11} />
          <span>仅监听 {DEFAULT_PORT_FORWARD_BIND}</span>
        </span>
      </div>

      {/* Minimal Status / Permission Banners (only when needed) */}
      {!isTauri && (
        <div
          role="status"
          className="mb-3 rounded-lg border border-[#e5e7ec] bg-white px-3.5 py-2 text-[12px] text-[#555c68] flex items-center gap-2 shrink-0"
        >
          <AlertTriangle size={14} className="text-[#d97706] shrink-0" />
          <span>
            纯浏览器预览模式 · 规则变更仅保存在当前预览会话，真实本地 127.0.0.1 TCP 转发需在 Tauri 桌面客户端运行。
          </span>
        </div>
      )}

      {!effectiveGate.enabled && effectiveGate.reason && (
        <div
          role="alert"
          className="mb-3 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3.5 py-2 text-[12px] text-[#dc2626] flex items-center gap-2 shrink-0"
        >
          <ShieldAlert size={14} className="shrink-0" />
          <span>{effectiveGate.reason}</span>
        </div>
      )}

      {disconnectedReason && (
        <div
          role="status"
          className="mb-3 rounded-lg border border-[#fde68a] bg-[#fffbeb] px-3.5 py-2 text-[12px] text-[#b45309] flex items-center gap-2 shrink-0"
        >
          <AlertTriangle size={14} className="shrink-0" />
          <span>{disconnectedReason}</span>
        </div>
      )}

      {bannerError && (
        <div
          role="alert"
          className="mb-3 rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3.5 py-2 text-[12px] text-[#dc2626] flex items-center justify-between gap-2 shrink-0"
        >
          <span className="flex items-center gap-2">
            <ShieldAlert size={14} />
            {bannerError}
          </span>
          <button
            type="button"
            className="text-[12px] text-[#266eff] hover:underline shrink-0"
            onClick={() => void loadRules(false)}
          >
            重试
          </button>
        </div>
      )}

      {/* Single White Bordered Mapping List Card (ZERO VIP Banner!) */}
      <section className="uu-card flex-1 flex flex-col bg-white border border-[#e5e7ec] rounded-lg overflow-hidden min-h-0">
        <div className="h-12 px-5 border-b border-[#eef0f4] flex items-center justify-between gap-3 shrink-0">
          <strong className="text-[14.5px] font-semibold text-[#1f2329]">映射列表</strong>
          <div className="flex items-center gap-3">
            <button
              type="button"
              title="刷新映射列表"
              aria-label="刷新映射列表"
              disabled={!effectiveGate.enabled || loading}
              onClick={() => void loadRules(false)}
              className="uu-btn-ghost w-7 h-7 rounded-md inline-flex items-center justify-center text-[#555c68] hover:bg-[#f2f4f7]"
            >
              <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
            </button>
            <button
              type="button"
              disabled={!canMutate}
              title={
                !effectiveGate.enabled
                  ? (effectiveGate.reason ?? "未授予端口映射权限")
                  : (disconnectedReason ?? "添加本地 127.0.0.1 端口映射规则")
              }
              onClick={openAddModal}
              className="inline-flex items-center gap-1.5 text-[13.5px] font-medium text-[#1f2329] hover:text-[#266eff] transition-colors"
            >
              <PlusCircle size={15} />
              <span>添加</span>
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto min-h-0">
          <table className="uu-table w-full text-[13px] border-collapse">
            <thead className="sticky top-0 text-[#8f959e] text-left bg-[#fafbfc] border-b border-[#eef0f4]">
              <tr>
                <th className="py-2.5 pl-5 pr-3 font-normal">名称</th>
                <th className="py-2.5 px-3 font-normal">本地端口</th>
                <th className="py-2.5 px-3 font-normal">目标地址</th>
                <th className="py-2.5 px-3 font-normal">目标端口</th>
                <th className="py-2.5 px-3 font-normal">映射状态</th>
                <th className="py-2.5 pl-3 pr-5 font-normal text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#eef0f4]">
              {rules.map((r) => {
                const localAddr = formatLocalForwardAddress(r);
                const remoteAddr = `${r.remote_host}:${r.remote_port}`;
                return (
                  <tr key={r.id} className="hover:bg-[#fafbfc] transition-colors">
                    <td className="py-3 pl-5 pr-3 font-medium text-[#1f2329]" title={r.name}>
                      {r.name}
                    </td>
                    <td className="py-3 px-3 mono text-[#1f2329] whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        <span>{localAddr}</span>
                        <CopyButton title={`复制 ${localAddr}`} text={localAddr} />
                      </span>
                    </td>
                    <td className="py-3 px-3 mono text-[#1f2329] whitespace-nowrap" title={remoteAddr}>
                      {r.remote_host}
                    </td>
                    <td className="py-3 px-3 mono text-[#1f2329] whitespace-nowrap">
                      {r.remote_port}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <div className="flex flex-col">
                        <span
                          className={`inline-flex items-center gap-1 text-[13px] font-medium ${
                            r.enabled ? "text-[#22c55e]" : "text-[#8f959e]"
                          }`}
                        >
                          {r.enabled ? (
                            <>
                              <Check size={13} />
                              <span>成功</span>
                            </>
                          ) : (
                            <span>已停用</span>
                          )}
                        </span>
                        <span className="text-[11px] text-[#8f959e] mono mt-0.5">
                          {r.active_connections} 连接 · ↑ {formatByteSize(r.bytes_tx)} / ↓{" "}
                          {formatByteSize(r.bytes_rx)}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 pl-3 pr-5 whitespace-nowrap">
                      <div className="flex items-center justify-end gap-2">
                        <Switch
                          checked={r.enabled}
                          disabled={!canMutate}
                          aria-label={r.name}
                          onChange={(enabled) => void handleToggle(r, enabled)}
                        />
                        <button
                          type="button"
                          title="编辑规则"
                          aria-label={`编辑 ${r.name}`}
                          disabled={!canMutate}
                          onClick={() => openEditModal(r)}
                          className="w-7 h-7 rounded-md inline-flex items-center justify-center text-[#555c68] hover:bg-[#eef0f4] hover:text-[#1f2329]"
                        >
                          <Pencil size={13} />
                        </button>
                        <button
                          type="button"
                          title="删除规则"
                          aria-label={`删除 ${r.name}`}
                          disabled={!canMutate}
                          onClick={() => setRemoveTarget(r)}
                          className="w-7 h-7 rounded-md inline-flex items-center justify-center text-[#555c68] hover:bg-[#fee2e2] hover:text-[#dc2626]"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!rules.length && (
            <p className="empty py-12 text-center text-[13px] text-[#8f959e]">
              {loading ? "正在加载端口映射规则…" : "暂无映射规则，点击右上角「添加」创建"}
            </p>
          )}
        </div>
      </section>

      {/* Clean 4-Row UU Add / Edit Mapping Rule Dialog */}
      <Sheet
        title={editingRule ? "编辑映射规则" : "添加映射规则"}
        open={modalOpen}
        close={closeFormModal}
      >
        <form
          key={editingRule?.id ?? "new-rule"}
          className="flex flex-col gap-3"
          onSubmit={(e) => void handleRuleSubmit(e)}
        >
          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-4 py-3 flex items-center justify-between gap-4">
            <label htmlFor="pf-rule-name" className="text-[13px] text-[#1f2329] shrink-0">
              规则名称
            </label>
            <Input
              id="pf-rule-name"
              required
              autoFocus
              name="name"
              defaultValue={editingRule?.name ?? ""}
              maxLength={40}
              placeholder="请输入名称"
              className="w-[210px] text-[13px]"
            />
          </div>

          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-4 py-3 flex items-center justify-between gap-4">
            <div className="shrink-0">
              <label htmlFor="pf-local-port" className="text-[13px] text-[#1f2329] block">
                本地端口
              </label>
              <span className="text-[11px] text-[#8f959e] mono">
                锁定 {DEFAULT_PORT_FORWARD_BIND}
              </span>
            </div>
            <Input
              id="pf-local-port"
              required
              name="localPort"
              type="number"
              min={1}
              max={65535}
              defaultValue={editingRule ? String(editingRule.local_port) : ""}
              placeholder="请输入端口 (1–65535)"
              className="w-[210px] mono text-[13px]"
            />
          </div>

          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-4 py-3 flex items-center justify-between gap-4">
            <label htmlFor="pf-target-host" className="text-[13px] text-[#1f2329] shrink-0">
              目标地址
            </label>
            <Input
              id="pf-target-host"
              required
              name="host"
              defaultValue={editingRule?.remote_host ?? DEFAULT_PORT_FORWARD_BIND}
              maxLength={100}
              placeholder="请输入目标主机地址"
              className="w-[210px] mono text-[13px]"
            />
          </div>

          <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-4 py-3 flex items-center justify-between gap-4">
            <label htmlFor="pf-target-port" className="text-[13px] text-[#1f2329] shrink-0">
              目标端口
            </label>
            <Input
              id="pf-target-port"
              required
              name="targetPort"
              type="number"
              min={1}
              max={65535}
              defaultValue={editingRule ? String(editingRule.remote_port) : ""}
              placeholder="请输入目标端口"
              className="w-[210px] mono text-[13px]"
            />
          </div>

          {formError && <p className="error text-[12px] px-1">{formError}</p>}

          <div className="grid grid-cols-2 gap-3 pt-2 border-t border-[#eef0f4]">
            <button
              type="submit"
              disabled={submitting}
              className="uu-btn uu-btn-primary h-9 rounded-md border border-[#266eff] bg-[#266eff] text-white text-[13px] font-medium hover:bg-[#1a5be6]"
            >
              {submitting ? "正在保存…" : editingRule ? "保存修改" : "保存后立即启用"}
            </button>
            <button
              type="button"
              onClick={closeFormModal}
              className="uu-btn h-9 rounded-md border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb]"
            >
              取消
            </button>
          </div>
        </form>
      </Sheet>

      {/* Delete Confirmation Sheet */}
      <Sheet title="删除映射规则" open={!!removeTarget} close={() => setRemoveTarget(undefined)}>
        <div className="flex flex-col gap-4">
          <p className="text-[13px] text-[#555c68] leading-relaxed">
            确认删除「{removeTarget?.name}」（
            <span className="mono text-[#1f2329]">
              {removeTarget ? formatLocalForwardAddress(removeTarget) : ""}
            </span>
            ）？删除后将立即停止本地回环监听并断开活动连接。
          </p>
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              disabled={submitting}
              onClick={() => void handleConfirmRemove()}
              className="h-9 rounded-md bg-[#e0463c] text-white text-[13px] font-medium hover:bg-[#c7352c]"
            >
              {submitting ? "正在删除…" : "确认删除"}
            </button>
            <button
              type="button"
              onClick={() => setRemoveTarget(undefined)}
              className="uu-btn h-9 rounded-md border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb]"
            >
              取消
            </button>
          </div>
        </div>
      </Sheet>
    </div>
  );
}

// ---------------------------------------------------------------------------
// TerminalPage (1:1 UU Remote Standalone Sub-Window — Real ConPTY/PTY via :48191)
// ---------------------------------------------------------------------------

interface ManagedTerminalSession {
  info: TerminalSessionInfo;
  label: string;
  createdAt: string;
  status: "connected" | "exited" | "revoked" | "error";
  statusMessage: string | null;
  output: string;
}

export function TerminalPage({
  device,
  store = desktopStore,
  bridge = tauriBridge,
  hostCapabilities,
  sessionGrant,
}: TerminalPageProps) {
  const snapshot = useDesktopStore(store);
  const isTauri = bridge.isTauriRuntime();
  const { showToast } = useToast();

  const resolvedHostCaps =
    hostCapabilities !== undefined
      ? hostCapabilities
      : snapshot.hostRuntimeStatus?.capabilities ?? null;
  const resolvedGrant = resolveEffectiveGrant(device.id, snapshot.activeGrant, sessionGrant);

  const gate = useMemo(
    () => resolveTerminalGate(isTauri, resolvedHostCaps, resolvedGrant),
    [isTauri, resolvedHostCaps, resolvedGrant]
  );

  const [sessions, setSessions] = useState<ManagedTerminalSession[]>([]);
  const [activeTerminalId, setActiveTerminalId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [cmd, setCmd] = useState("");
  const [dimensions, setDimensions] = useState<{ cols: number; rows: number }>({
    cols: 100,
    rows: 30,
  });

  const liveTerminalIdsRef = useRef<Set<string>>(new Set());
  const sessionSeqRef = useRef(1);
  const mountedRef = useRef(true);
  const viewportRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const dimensionsRef = useRef(dimensions);
  dimensionsRef.current = dimensions;

  const activeSession = useMemo(
    () => sessions.find((s) => s.info.terminal_id === activeTerminalId) ?? null,
    [activeTerminalId, sessions]
  );

  const appendSessionOutput = useCallback((terminalId: string, chunk: string) => {
    if (!chunk) return;
    setSessions((prev) =>
      prev.map((item) => {
        if (item.info.terminal_id !== terminalId) return item;
        const combined = item.output + chunk;
        const trimmed =
          combined.length > MAX_TERMINAL_BUFFER_CHARS
            ? combined.slice(combined.length - MAX_TERMINAL_BUFFER_CHARS)
            : combined;
        return { ...item, output: trimmed };
      })
    );
  }, []);

  const closeAllLiveTerminals = useCallback(async () => {
    const ids = Array.from(liveTerminalIdsRef.current);
    liveTerminalIdsRef.current.clear();
    if (ids.length === 0) return;
    await Promise.allSettled(ids.map((id) => closeTerminalSessionAction(bridge, id)));
  }, [bridge]);

  // Reset sessions cleanly when target device changes.
  useEffect(() => {
    void closeAllLiveTerminals();
    setSessions([]);
    setActiveTerminalId(null);
    setListError(null);
    setCmd("");
    sessionSeqRef.current = 1;
  }, [closeAllLiveTerminals, device.id]);

  // Enforce mid-session capability revocation: close all live PTYs immediately.
  useEffect(() => {
    if (!gate.allowed) {
      void closeAllLiveTerminals();
      setSessions((prev) =>
        prev.map((s) =>
          s.status === "connected"
            ? {
                ...s,
                status: gate.status === "revoked" ? "revoked" : "error",
                statusMessage: gate.reason,
              }
            : s
        )
      );
    }
  }, [closeAllLiveTerminals, gate.allowed, gate.reason, gate.status]);

  // Cleanup all live PTYs on unmount so no orphan shell process remains.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const ids = Array.from(liveTerminalIdsRef.current);
      liveTerminalIdsRef.current.clear();
      for (const id of ids) {
        void bridge.terminalClose(id).catch(() => {});
      }
    };
  }, [bridge]);

  // Subscribe to real Tauri PTY output/exited/error event stream with 100% cleanup.
  useEffect(() => {
    if (!isTauri) return;
    let cancelled = false;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      const settled = await Promise.allSettled(
        TERMINAL_EVENT_NAMES.map((eventName) =>
          listen<unknown>(eventName, (event) => {
            if (cancelled) return;
            const parsed = normalizeTerminalEventPayload(eventName, event.payload);
            if (!parsed) return;

            if (parsed.kind === "output") {
              try {
                const decoded = decodeBase64ToUtf8(parsed.data_b64);
                appendSessionOutput(parsed.terminal_id, stripAnsiSequences(decoded));
              } catch {
                appendSessionOutput(parsed.terminal_id, "\n[终端输出解码异常]\n");
              }
            } else if (parsed.kind === "exited") {
              liveTerminalIdsRef.current.delete(parsed.terminal_id);
              const detail =
                parsed.reason ??
                (parsed.exit_code !== null
                  ? `远端 Shell 已退出 (退出码 ${parsed.exit_code})`
                  : "远端 Shell 会话已退出");
              setSessions((prev) =>
                prev.map((s) =>
                  s.info.terminal_id === parsed.terminal_id
                    ? {
                        ...s,
                        status: "exited",
                        statusMessage: detail,
                        output: `${s.output}\n[${detail}]\n`,
                      }
                    : s
                )
              );
            } else if (parsed.kind === "error") {
              const lower = parsed.message.toLowerCase();
              const isRevoked =
                lower.includes("revoked") ||
                lower.includes("unauthorized") ||
                parsed.message.includes("撤销") ||
                parsed.message.includes("未授权");
              if (isRevoked) {
                liveTerminalIdsRef.current.delete(parsed.terminal_id);
              }
              setSessions((prev) =>
                prev.map((s) =>
                  s.info.terminal_id === parsed.terminal_id
                    ? {
                        ...s,
                        status: isRevoked ? "revoked" : "error",
                        statusMessage: parsed.message,
                        output: `${s.output}\n[错误: ${parsed.message}]\n`,
                      }
                    : s
                )
              );
            }
          })
        )
      );

      for (const res of settled) {
        if (res.status === "fulfilled") {
          if (cancelled) {
            res.value();
          } else {
            unlisteners.push(res.value);
          }
        }
      }
    };

    void setup();
    return () => {
      cancelled = true;
      for (const fn of unlisteners) {
        try {
          fn();
        } catch {
          // Ignore teardown errors.
        }
      }
    };
  }, [appendSessionOutput, isTauri]);

  // Observe active terminal viewport size and sync PTY cols/rows via bridge.terminalResize.
  useEffect(() => {
    const el = viewportRef.current;
    if (!el || !activeTerminalId || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (!rect || rect.width <= 0 || rect.height <= 0) return;
      const next = clampTerminalDimensions(
        Math.floor((rect.width - 36) / 8.2),
        Math.floor((rect.height - 64) / 22)
      );
      setDimensions((prev) => {
        if (prev.cols === next.cols && prev.rows === next.rows) return prev;
        if (liveTerminalIdsRef.current.has(activeTerminalId)) {
          void resizeTerminalSessionAction(bridge, activeTerminalId, next.cols, next.rows).catch(
            () => {}
          );
        }
        return next;
      });
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [activeTerminalId, bridge]);

  // Auto-scroll active viewport to bottom on new PTY output.
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [activeSession?.output]);

  const handleCreateSession = useCallback(async () => {
    if (!gate.allowed) {
      setListError(gate.reason);
      return;
    }
    setCreating(true);
    setListError(null);
    try {
      const info = await openTerminalSessionAction(
        bridge,
        device.id,
        dimensionsRef.current.cols,
        dimensionsRef.current.rows,
        gate
      );
      if (!mountedRef.current) {
        await closeTerminalSessionAction(bridge, info.terminal_id).catch(() => {});
        return;
      }
      liveTerminalIdsRef.current.add(info.terminal_id);
      const label = `session${sessionSeqRef.current}`;
      sessionSeqRef.current += 1;
      const created: ManagedTerminalSession = {
        info,
        label,
        createdAt: formatSessionTimestamp(new Date()),
        status: "connected",
        statusMessage: null,
        output: `[已连接 ${device.name} · ${info.shell}${
          info.pid ? ` (PID ${info.pid})` : ""
        } · ${info.cols}×${info.rows}]\n`,
      };
      setSessions((prev) => [created, ...prev]);
      setActiveTerminalId(info.terminal_id);
      setCmd("");
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = formatErrorMessage(err);
      setListError(msg);
      showToast(msg, { type: "error" });
    } finally {
      if (mountedRef.current) setCreating(false);
    }
  }, [bridge, device.id, device.name, gate, showToast]);

  const handleCloseSession = useCallback(
    async (terminalId: string) => {
      liveTerminalIdsRef.current.delete(terminalId);
      try {
        await closeTerminalSessionAction(bridge, terminalId);
      } catch {
        // Best-effort remote PTY close.
      }
      setSessions((prev) => prev.filter((s) => s.info.terminal_id !== terminalId));
      setActiveTerminalId((curr) => (curr === terminalId ? null : curr));
    },
    [bridge]
  );

  async function handleSubmitCommand(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!activeSession || !gate.allowed || activeSession.status !== "connected") return;
    const targetId = activeSession.info.terminal_id;
    const line = cmd;
    setCmd("");
    try {
      await sendTerminalCommand(bridge, targetId, line, device.os);
    } catch (err) {
      const msg = formatErrorMessage(err);
      const isRevoked =
        isTauriBridgeError(err) && (err.code === "revoked" || err.code === "unauthorized");
      if (isRevoked) {
        liveTerminalIdsRef.current.delete(targetId);
      }
      setSessions((prev) =>
        prev.map((s) =>
          s.info.terminal_id === targetId
            ? {
                ...s,
                status: isRevoked ? "revoked" : "error",
                statusMessage: msg,
              }
            : s
        )
      );
      showToast(msg, { type: "error" });
    }
  }

  async function handleSendCtrlC() {
    if (!activeSession || !gate.allowed || activeSession.status !== "connected") return;
    try {
      await bridge.terminalWrite(activeSession.info.terminal_id, encodeUtf8ToBase64("\x03"));
    } catch (err) {
      const msg = formatErrorMessage(err);
      showToast(msg, { type: "error" });
    }
  }

  // Active PTY Dark Monospace Viewport (Exact UU Remote Open Terminal State)
  if (activeSession) {
    const canWrite = gate.allowed && activeSession.status === "connected";
    const statusDotColor =
      activeSession.status === "connected"
        ? "#22c55e"
        : activeSession.status === "exited"
          ? "#f59e0b"
          : "#ef4444";

    return (
      <div className="uu-tool-window h-full min-h-0 flex flex-col p-0 bg-[#161920] text-[#e5e7eb]">
        <div className="h-10 px-4 bg-[#1f232c] border-b border-white/10 flex items-center justify-between gap-3 text-[12px] shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{ background: statusDotColor }}
            />
            <span className="font-medium text-white truncate">
              {device.name} — {activeSession.label} ({activeSession.info.shell}
              {activeSession.info.pid ? ` · PID ${activeSession.info.pid}` : ""})
            </span>
            <span className="mono text-[#8f959e] shrink-0">
              {dimensions.cols}×{dimensions.rows}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={!canWrite}
              onClick={() => void handleSendCtrlC()}
              className="h-7 px-2.5 rounded border border-white/15 text-[11.5px] text-white/85 hover:bg-white/10 disabled:opacity-40"
              title="发送中断信号 (Ctrl+C)"
            >
              Ctrl+C
            </button>
            <button
              type="button"
              disabled={!activeSession.output}
              onClick={() =>
                setSessions((prev) =>
                  prev.map((s) =>
                    s.info.terminal_id === activeSession.info.terminal_id
                      ? { ...s, output: "" }
                      : s
                  )
                )
              }
              className="h-7 px-2.5 rounded border border-white/15 text-[11.5px] text-white/85 hover:bg-white/10 disabled:opacity-40 inline-flex items-center gap-1"
            >
              <Trash2 size={12} />
              <span>清屏</span>
            </button>
            {!canWrite && gate.allowed && (
              <button
                type="button"
                disabled={creating}
                onClick={() => void handleCreateSession()}
                className="h-7 px-2.5 rounded bg-[#266eff] text-[11.5px] text-white hover:bg-[#1a5be6] inline-flex items-center gap-1"
              >
                <RotateCcw size={12} />
                <span>新建会话</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleCloseSession(activeSession.info.terminal_id)}
              className="h-7 px-2.5 rounded border border-red-400/30 text-[11.5px] text-red-300 hover:bg-red-500/20"
            >
              关闭
            </button>
            <button
              type="button"
              onClick={() => setActiveTerminalId(null)}
              className="h-7 px-2.5 rounded text-[11.5px] text-white/75 hover:text-white hover:bg-white/10 inline-flex items-center gap-1"
            >
              <ArrowLeft size={12} />
              <span>返回会话列表</span>
            </button>
          </div>
        </div>

        {(!gate.allowed || activeSession.statusMessage) && (
          <div
            role={
              !gate.allowed ||
              activeSession.status === "revoked" ||
              activeSession.status === "error"
                ? "alert"
                : "status"
            }
            className="px-4 py-2 text-[12px] bg-[#2a1d20] border-b border-red-500/30 text-red-300 flex items-center gap-2 shrink-0"
          >
            <ShieldAlert size={14} className="shrink-0" />
            <span>{!gate.allowed ? gate.reason : activeSession.statusMessage}</span>
          </div>
        )}

        <div
          ref={viewportRef}
          className="uu-term-viewport terminal mono flex-1 min-h-0 p-4 overflow-y-auto bg-[#161920] text-[#e5e7eb]"
          onClick={() => {
            if (canWrite) inputRef.current?.focus();
          }}
        >
          {activeSession.output ? (
            <pre className="m-0 whitespace-pre-wrap break-all font-mono text-[13px] leading-relaxed">
              {activeSession.output}
            </pre>
          ) : (
            <p className="text-[12px] text-white/50">
              {canWrite ? "PTY 已就绪，请输入命令按 Enter 发送。" : gate.reason ?? "会话已结束"}
            </p>
          )}

          <form
            onSubmit={(e) => void handleSubmitCommand(e)}
            className="mt-2.5 flex items-center gap-2"
          >
            <span className="select-none text-[#4ade80]">
              {device.os === "windows" ? "PTY>" : "$"}
            </span>
            <input
              ref={inputRef}
              aria-label="远端终端命令输入"
              value={cmd}
              disabled={!canWrite}
              placeholder={
                canWrite
                  ? "输入命令按 Enter 发送…"
                  : (!gate.allowed ? gate.reason : activeSession.statusMessage) ??
                    "终端未连接，输入已禁用"
              }
              onChange={(e) => setCmd(e.target.value)}
              onKeyDown={(e) => {
                if (
                  e.ctrlKey &&
                  e.key.toLowerCase() === "c" &&
                  !window.getSelection()?.toString()
                ) {
                  e.preventDefault();
                  void handleSendCtrlC();
                }
              }}
              autoFocus={canWrite}
              spellCheck={false}
              className="flex-1 bg-transparent text-white placeholder:text-white/40 focus:outline-none font-mono text-[13px]"
            />
            <button
              type="submit"
              disabled={!canWrite}
              title="发送命令"
              aria-label="发送命令"
              className="w-7 h-7 rounded inline-flex items-center justify-center text-white/75 hover:bg-white/10 disabled:opacity-35"
            >
              <Send size={13} />
            </button>
          </form>
        </div>
      </div>
    );
  }

  // UU Remote Terminal Session Card List View (Default State)
  const headerConnected = gate.allowed && device.online;
  const headerStatusText = !isTauri
    ? "纯浏览器预览"
    : !gate.allowed
      ? gate.status === "revoked"
        ? "授权已撤销"
        : "权限受限"
      : device.online
        ? "已连接"
        : "设备离线";

  return (
    <div className="uu-tool-window h-full min-h-0 flex flex-col bg-[#f7f8fa] text-[#1f2329] px-6 py-5 overflow-y-auto">
      {/* Clean UU Header: Device Name + Status Dot + Create New Terminal Session Button */}
      <div className="uu-tool-header flex items-center justify-between gap-4 mb-5 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <h1 className="text-[19px] font-bold tracking-tight text-[#1f2329] truncate">
            {device.name}
          </h1>
          <span className="inline-flex items-center gap-1.5 text-[12.5px] text-[#555c68] shrink-0">
            <span
              className="w-2 h-2 rounded-full"
              style={{
                background: headerConnected
                  ? "#22c55e"
                  : gate.status === "revoked"
                    ? "#e0463c"
                    : "#b8bec8",
              }}
            />
            {headerStatusText}
          </span>
        </div>

        <button
          type="button"
          className="uu-btn inline-flex items-center justify-center h-9 px-5 rounded-md border border-[#d8dde6] bg-white text-[13px] font-medium text-[#1f2329] hover:bg-[#f6f8fb] hover:border-[#c8cfdb] shrink-0"
          disabled={!gate.allowed || creating}
          title={gate.reason ?? "创建新的远端 PTY 终端会话"}
          onClick={() => void handleCreateSession()}
        >
          {creating ? "正在创建…" : "创建新的终端会话"}
        </button>
      </div>

      {/* Minimal Gating / Error Notice Banner */}
      {(!gate.allowed || listError) && (
        <div
          role={!gate.allowed && gate.status !== "preview_unsupported" ? "alert" : "status"}
          className={`mb-4 rounded-lg border px-4 py-2.5 text-[12px] flex items-center gap-2 shrink-0 ${
            !gate.allowed && gate.status === "preview_unsupported"
              ? "border-[#e5e7ec] bg-white text-[#555c68]"
              : "border-[#fecaca] bg-[#fef2f2] text-[#dc2626]"
          }`}
        >
          {!gate.allowed && gate.status === "preview_unsupported" ? (
            <AlertTriangle size={14} className="text-[#d97706] shrink-0" />
          ) : (
            <ShieldAlert size={14} className="shrink-0" />
          )}
          <span>{listError ?? gate.reason}</span>
        </div>
      )}

      {/* Session Card List */}
      {sessions.length > 0 ? (
        <div className="space-y-3">
          {sessions.map((s) => (
            <div
              key={s.info.terminal_id}
              className="uu-card uu-term-card bg-white border border-[#e5e7ec] rounded-lg px-5 py-4 flex items-center justify-between gap-4"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-[15px] font-medium text-[#1f2329]">{s.label}</span>
                  <span className="mono text-[12px] text-[#555c68]">
                    {s.info.shell}
                    {s.info.pid ? ` · PID ${s.info.pid}` : ""}
                  </span>
                  {s.status !== "connected" && (
                    <span className="px-1.5 py-0.5 rounded bg-[#f2f4f7] text-[11px] text-[#8f959e]">
                      {s.status === "exited"
                        ? "已退出"
                        : s.status === "revoked"
                          ? "授权已撤销"
                          : "异常"}
                    </span>
                  )}
                </div>
                <div className="text-[12.5px] text-[#8f959e] mt-1">{s.createdAt}</div>
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                <button
                  type="button"
                  className="uu-btn inline-flex items-center justify-center h-8 px-4 rounded-md border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
                  onClick={() => setActiveTerminalId(s.info.terminal_id)}
                >
                  打开终端
                </button>
                <button
                  type="button"
                  className="uu-btn-ghost inline-flex items-center justify-center h-8 px-3 rounded-md text-[12.5px] text-[#555c68] hover:bg-[#fee2e2] hover:text-[#dc2626]"
                  onClick={() => void handleCloseSession(s.info.terminal_id)}
                >
                  关闭
                </button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="uu-card bg-white border border-[#e5e7ec] rounded-lg px-6 py-10 flex flex-col items-center justify-center text-center gap-2">
          <Terminal size={28} className="text-[#b8bec8]" />
          <div className="text-[14px] font-medium text-[#1f2329]">暂无活动终端会话</div>
          <p className="text-[12.5px] text-[#8f959e] max-w-[420px]">
            {gate.allowed
              ? "点击右上角「创建新的终端会话」，无需开启远控画面即可直接操作远端命令行。"
              : gate.reason}
          </p>
        </div>
      )}
    </div>
  );
}
