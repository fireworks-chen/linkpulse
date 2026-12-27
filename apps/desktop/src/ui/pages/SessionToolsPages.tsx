import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  Button,
  Card,
  Input,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Switch,
  useToast,
} from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  AlertTriangle,
  ArrowLeft,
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
  X,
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
import { CopyButton, IconButton, Mark, qualities, Segment, Sheet, Status } from "../OsIcon";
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
  const gate = capabilitiesGate(hostCaps, grant, nowMs !== undefined ? { nowMs } : undefined).terminal;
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
  }, [fullscreen, nav.prefs.localKeys, nav.prefs.shortcuts, renderWebViewPreview, triggerSendSas, watch]);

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
        desc: "独立 :48191 PTY 命令行，无需视频流",
        icon: Terminal,
        gate: gates.terminal,
      },
      {
        kind: "port-forwarding",
        label: "端口映射",
        desc: "默认锁定 127.0.0.1 安全回环 TCP 转发",
        icon: Network,
        gate: gates.portMapping,
      },
      {
        kind: "file-transfer",
        label: "文件传输",
        desc: "双栏目录浏览与四源统一队列",
        icon: FolderSync,
        gate: gates.fileTransfer,
      },
    ];

    return (
      <div
        className="page tools h-full overflow-y-auto"
        data-testid="native-session-summary"
      >
        <div className="between mb-5 flex-wrap gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                nav.navigate((r.kind === "session" && r.source) || { kind: "device", deviceId: d.id })
              }
            >
              <ArrowLeft size={15} />
              返回设备页
            </Button>
            <div className="min-w-0">
              <h1 className="truncate">{d.name} · 原生会话控制摘要</h1>
              <p className="meta">
                远程画面由原生 GPU 窗口独立渲染（WebView 绝不渲染远程视频帧）
              </p>
            </div>
          </div>
          <Status
            online={Boolean(activeSession) || d.online}
            label={
              activeSession
                ? effectiveViewOnly
                  ? "原生窗口运行中 · 仅观看"
                  : "原生窗口运行中 · 完整控制"
                : d.online
                  ? "设备在线 · 独立控制摘要"
                  : "设备离线"
            }
          />
        </div>

        {actionError && (
          <div
            role="alert"
            className="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs flex items-center gap-2 text-red-600 dark:text-red-400"
          >
            <ShieldAlert size={15} />
            <span>{actionError}</span>
          </div>
        )}

        <Card className="grouped mb-5">
          <div className="between">
            <span>渲染通道</span>
            <span className="mono">{formatNativeBackendLabel(activeSession?.backend)}</span>
          </div>
          <div className="between">
            <span>会话标识</span>
            <span className="mono">{activeSession?.session_id ?? "当前无活动视频会话"}</span>
          </div>
          <div className="between">
            <span>控制模式</span>
            <span>
              {effectiveViewOnly ? "仅观看模式" : "完整键鼠控制"} · 画质 {quality}
              {activeSession?.virtual_display ? " · 独立虚拟屏" : ""}
            </span>
          </div>
          <div className="between">
            <span>目标主机</span>
            <span className="mono">
              {d.systemVersion}
              {d.ip ? ` · ${d.ip}` : ""}
            </span>
          </div>
        </Card>

        <div className="grouped p-4 mb-5">
          <div className="between flex-wrap gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                loading={sendingSas}
                loadingText="正在发送…"
                disabled={sasDisabled}
                title={sasHint ?? "向被控端发送 Ctrl+Alt+Del 安全注意序列"}
                onClick={() => void triggerSendSas()}
              >
                <Shield size={15} />
                发送 Ctrl+Alt+Del
              </Button>
              <Button
                variant="destructive"
                size="sm"
                loading={disconnecting}
                loadingText="正在断开…"
                onClick={() => void leave()}
              >
                <Power size={15} />
                断开连接
              </Button>
            </div>
            {sasHint && <small className="meta">{sasHint}</small>}
          </div>
        </div>

        <div className="section-line">
          <h2>安全工具快捷入口（:48191 业务总线）</h2>
          <small>支持独立于视频会话运行，权限由目标主机实时门控</small>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {quickTools.map(({ kind, label, desc, icon: Icon, gate }) => (
            <button
              key={kind}
              type="button"
              className="grouped p-4 text-left flex flex-col gap-2 hover:bg-[var(--hover)] transition-colors"
              onClick={() => openTool(kind)}
            >
              <div className="between w-full">
                <span className="flex items-center gap-2 font-semibold">
                  <Icon size={16} />
                  {label}
                </span>
                <Status online={gate.enabled} label={gate.enabled ? "已授权" : "受限"} />
              </div>
              <small>{desc}</small>
              {!gate.enabled && gate.reason && (
                <small className="error">{gate.reason}</small>
              )}
            </button>
          ))}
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
            <IconButton icon={Eye} title="观看模式" active={watch} onClick={() => setWatch(!watch)} />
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
          {stats && <span>预览态 · {fps} FPS · {quality}</span>}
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
// PortForwardingPage (Real TCP Mapping + 127.0.0.1 Lock + Live Stats)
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
  const [open, setOpen] = useState(false);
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
    setOpen(false);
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

  const activeCount = rules.filter((r) => r.enabled).length;
  const totalConns = rules.reduce((sum, r) => sum + (r.active_connections || 0), 0);

  async function handleAddSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const draft: PortForwardDraft = {
      name: String(data.get("name") ?? ""),
      localBind: DEFAULT_PORT_FORWARD_BIND,
      localPort: Number(data.get("localPort")),
      remoteHost: String(data.get("host") ?? ""),
      remotePort: Number(data.get("targetPort")),
      enabled: true,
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
      setRules((prev) => [...prev.filter((item) => item.id !== saved.id), saved]);
      setOpen(false);
      setBannerError(null);
      showToast(`已启用映射 ${formatLocalForwardAddress(saved)}`, { type: "info" });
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
    <div className="page tools">
      <div className="between mb-4 flex-wrap gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <Status
            online={device.online && effectiveGate.enabled && !disconnectedReason}
            label={
              (device.ip ? `${device.ip} · ` : "") +
              `${activeCount} 条运行中 · ${totalConns} 个活动连接`
            }
          />
          <span className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[11px] text-muted-foreground mono">
            <Lock size={11} />
            仅监听 127.0.0.1
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={!effectiveGate.enabled || loading}
            onClick={() => void loadRules(false)}
          >
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
            刷新
          </Button>
          <Button
            size="sm"
            variant="primary"
            disabled={!canMutate}
            title={
              !effectiveGate.enabled
                ? (effectiveGate.reason ?? "未授予端口映射权限")
                : (disconnectedReason ?? "添加本地 127.0.0.1 端口映射")
            }
            onClick={() => {
              setOpen(true);
              setFormError("");
            }}
          >
            添加映射
          </Button>
        </div>
      </div>

      {!isTauri && (
        <div className="mb-4 rounded-xl border border-border bg-card px-4 py-2.5 text-xs text-muted-foreground flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>
            纯浏览器预览模式 · 规则变更仅保存在当前预览会话，真实本地 TCP 回环转发需在 Tauri 桌面客户端运行。
          </span>
        </div>
      )}

      {!effectiveGate.enabled && effectiveGate.reason && (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-600 dark:text-red-400 flex items-center gap-2"
        >
          <ShieldAlert size={15} />
          <span>{effectiveGate.reason}</span>
        </div>
      )}

      {disconnectedReason && (
        <div
          role="status"
          className="mb-4 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-700 dark:text-amber-300 flex items-center gap-2"
        >
          <AlertTriangle size={15} />
          <span>{disconnectedReason}</span>
        </div>
      )}

      {bannerError && (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-600 dark:text-red-400 flex items-center justify-between gap-2"
        >
          <span className="flex items-center gap-2">
            <ShieldAlert size={15} />
            {bannerError}
          </span>
          <button
            type="button"
            className="link text-xs"
            onClick={() => void loadRules(false)}
          >
            重试
          </button>
        </div>
      )}

      <div className="grouped overflow-x-auto">
        <table className="port-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>本地监听 (127.0.0.1)</th>
              <th>目标地址</th>
              <th>活动连接</th>
              <th>流量 (发 / 收)</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => {
              const localAddr = formatLocalForwardAddress(r);
              return (
                <tr key={r.id}>
                  <td title={r.name}>{r.name}</td>
                  <td className="mono">{localAddr}</td>
                  <td className="mono">
                    {r.remote_host}:{r.remote_port}
                  </td>
                  <td className="mono">{r.active_connections}</td>
                  <td className="mono">
                    ↑ {formatByteSize(r.bytes_tx)} / ↓ {formatByteSize(r.bytes_rx)}
                  </td>
                  <td>
                    <Status online={r.enabled} label={r.enabled ? "运行中" : "已停止"} />
                  </td>
                  <td>
                    <div className="flex gap-1 items-center">
                      <Switch
                        checked={r.enabled}
                        disabled={!canMutate}
                        aria-label={r.name}
                        onChange={(enabled) => void handleToggle(r, enabled)}
                      />
                      <CopyButton title={`复制 ${localAddr}`} text={localAddr} />
                      <IconButton
                        title="删除规则"
                        icon={X}
                        disabled={!canMutate}
                        onClick={() => setRemoveTarget(r)}
                      />
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!rules.length && (
          <p className="empty">
            {loading ? "正在加载端口映射规则…" : "暂无映射规则"}
          </p>
        )}
      </div>

      <Sheet title="添加端口映射" open={open} close={() => setOpen(false)}>
        <form className="form" onSubmit={(e) => void handleAddSubmit(e)}>
          <label>
            名称
            <Input required autoFocus name="name" maxLength={40} placeholder="例如：内部 Web / PostgreSQL" />
          </label>
          <label>
            本地监听地址（已锁定本机回环，防误暴露公网）
            <Input
              name="localBind"
              value={DEFAULT_PORT_FORWARD_BIND}
              readOnly
              disabled
              className="mono"
            />
          </label>
          <label>
            远端目标地址
            <Input
              required
              name="host"
              defaultValue={DEFAULT_PORT_FORWARD_BIND}
              maxLength={100}
              className="mono"
            />
          </label>
          <div className="flex gap-3">
            <label className="flex-1">
              本地端口
              <Input required name="localPort" type="number" min={1} max={65535} placeholder="18080" />
            </label>
            <label className="flex-1">
              目标端口
              <Input required name="targetPort" type="number" min={1} max={65535} placeholder="8080" />
            </label>
          </div>
          {formError && <p className="error">{formError}</p>}
          <Button type="submit" variant="primary" loading={submitting} loadingText="正在启用…">
            添加并启用
          </Button>
        </form>
      </Sheet>

      <Sheet title="删除映射规则" open={!!removeTarget} close={() => setRemoveTarget(undefined)}>
        <div className="form">
          <p>
            确认删除「{removeTarget?.name}」（
            <span className="mono">
              {removeTarget ? formatLocalForwardAddress(removeTarget) : ""}
            </span>
            ）？删除后将立即停止本地回环监听并断开活动连接。
          </p>
          <Button
            variant="destructive"
            loading={submitting}
            loadingText="正在删除…"
            onClick={() => void handleConfirmRemove()}
          >
            删除
          </Button>
        </div>
      </Sheet>
    </div>
  );
}

// ---------------------------------------------------------------------------
// TerminalPage (Real ConPTY/PTY via :48191, Independent of Video)
// ---------------------------------------------------------------------------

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

  const [status, setStatus] = useState<TerminalConnectionState>(() =>
    gate.allowed ? "idle" : gate.status
  );
  const [statusMessage, setStatusMessage] = useState<string | null>(() => gate.reason);
  const [sessionInfo, setSessionInfo] = useState<TerminalSessionInfo | null>(null);
  const [output, setOutput] = useState("");
  const [cmd, setCmd] = useState("");
  const [dimensions, setDimensions] = useState<{ cols: number; rows: number }>({
    cols: 100,
    rows: 30,
  });

  const terminalIdRef = useRef<string | null>(null);
  const connectEpochRef = useRef(0);
  const mountedRef = useRef(true);
  const viewportRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const dimensionsRef = useRef(dimensions);
  dimensionsRef.current = dimensions;

  const appendOutput = useCallback((chunk: string) => {
    if (!chunk) return;
    setOutput((prev) => {
      const next = prev + chunk;
      return next.length > MAX_TERMINAL_BUFFER_CHARS
        ? next.slice(next.length - MAX_TERMINAL_BUFFER_CHARS)
        : next;
    });
  }, []);

  const closeActiveTerminal = useCallback(async () => {
    const activeId = terminalIdRef.current;
    terminalIdRef.current = null;
    setSessionInfo(null);
    if (!activeId) return;
    try {
      await closeTerminalSessionAction(bridge, activeId);
    } catch {
      // Best-effort close on teardown or disconnect.
    }
  }, [bridge]);

  useEffect(() => {
    setOutput("");
    setCmd("");
  }, [device.id]);

  const openTerminal = useCallback(async () => {
    if (!gate.allowed) {
      setStatus(gate.status);
      setStatusMessage(gate.reason);
      return;
    }

    connectEpochRef.current += 1;
    const myEpoch = connectEpochRef.current;
    await closeActiveTerminal();
    if (!mountedRef.current || myEpoch !== connectEpochRef.current) return;

    setStatus("connecting");
    setStatusMessage("正在通过 :48191 安全总线建立远端 PTY 会话…");

    try {
      const info = await openTerminalSessionAction(
        bridge,
        device.id,
        dimensionsRef.current.cols,
        dimensionsRef.current.rows,
        gate
      );

      if (!mountedRef.current || myEpoch !== connectEpochRef.current) {
        await closeTerminalSessionAction(bridge, info.terminal_id).catch(() => {});
        return;
      }

      terminalIdRef.current = info.terminal_id;
      setSessionInfo(info);
      setStatus("connected");
      setStatusMessage(null);
      appendOutput(
        `[已连接 ${device.name} · ${info.shell}${info.pid ? ` (PID ${info.pid})` : ""} · ${info.cols}×${info.rows}]\n`
      );
    } catch (err) {
      if (!mountedRef.current || myEpoch !== connectEpochRef.current) return;
      const msg = formatErrorMessage(err);
      if (isTauriBridgeError(err) && (err.code === "revoked" || err.code === "unauthorized")) {
        setStatus("revoked");
      } else {
        setStatus("error");
      }
      setStatusMessage(msg);
    }
  }, [appendOutput, bridge, closeActiveTerminal, device.id, device.name, gate]);

  // Keep status synchronized with live capability gate changes (e.g., mid-session revoke).
  useEffect(() => {
    if (!gate.allowed) {
      connectEpochRef.current += 1;
      void closeActiveTerminal();
      setStatus(gate.status);
      setStatusMessage(gate.reason);
      return;
    }
    void openTerminal();
  }, [closeActiveTerminal, gate.allowed, gate.reason, gate.status, openTerminal]);

  // Cleanup active PTY on unmount so no orphan shell process remains.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      connectEpochRef.current += 1;
      const activeId = terminalIdRef.current;
      terminalIdRef.current = null;
      if (activeId) {
        void bridge.terminalClose(activeId).catch(() => {});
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
            if (!parsed || parsed.terminal_id !== terminalIdRef.current) return;

            if (parsed.kind === "output") {
              try {
                const decoded = decodeBase64ToUtf8(parsed.data_b64);
                appendOutput(stripAnsiSequences(decoded));
              } catch {
                appendOutput("\n[终端输出解码异常]\n");
              }
            } else if (parsed.kind === "exited") {
              terminalIdRef.current = null;
              setSessionInfo(null);
              const detail =
                parsed.reason ??
                (parsed.exit_code !== null
                  ? `远端 Shell 已退出 (退出码 ${parsed.exit_code})`
                  : "远端 Shell 会话已退出");
              setStatus("exited");
              setStatusMessage(detail);
              appendOutput(`\n[${detail}]\n`);
            } else if (parsed.kind === "error") {
              const lower = parsed.message.toLowerCase();
              const isRevoked =
                lower.includes("revoked") ||
                lower.includes("unauthorized") ||
                parsed.message.includes("撤销") ||
                parsed.message.includes("未授权");
              if (isRevoked) {
                terminalIdRef.current = null;
                setSessionInfo(null);
                setStatus("revoked");
              } else {
                setStatus("error");
              }
              setStatusMessage(parsed.message);
              appendOutput(`\n[错误: ${parsed.message}]\n`);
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
  }, [appendOutput, isTauri]);

  // Observe viewport size and sync PTY cols/rows via bridge.terminalResize.
  useEffect(() => {
    const el = viewportRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (!rect || rect.width <= 0 || rect.height <= 0) return;
      const next = clampTerminalDimensions(
        Math.floor((rect.width - 36) / 8.2),
        Math.floor((rect.height - 64) / 22)
      );
      setDimensions((prev) => {
        if (prev.cols === next.cols && prev.rows === next.rows) return prev;
        const activeId = terminalIdRef.current;
        if (activeId) {
          void resizeTerminalSessionAction(bridge, activeId, next.cols, next.rows).catch(() => {});
        }
        return next;
      });
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [bridge]);

  // Auto-scroll to bottom on new PTY output.
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [output]);

  const inputDisabled = !gate.allowed || status !== "connected" || !sessionInfo?.terminal_id;
  const canReconnect =
    gate.allowed &&
    (status === "idle" ||
      status === "exited" ||
      status === "disconnected" ||
      status === "error" ||
      status === "revoked");

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const activeId = terminalIdRef.current;
    if (inputDisabled || !activeId) return;
    const line = cmd;
    setCmd("");
    try {
      await sendTerminalCommand(bridge, activeId, line, device.os);
    } catch (err) {
      const msg = formatErrorMessage(err);
      if (isTauriBridgeError(err) && (err.code === "revoked" || err.code === "unauthorized")) {
        terminalIdRef.current = null;
        setSessionInfo(null);
        setStatus("revoked");
      } else {
        setStatus("error");
      }
      setStatusMessage(msg);
      showToast(msg, { type: "error" });
    }
  }

  async function handleSendCtrlC() {
    const activeId = terminalIdRef.current;
    if (inputDisabled || !activeId) return;
    try {
      await bridge.terminalWrite(activeId, encodeUtf8ToBase64("\x03"));
    } catch (err) {
      const msg = formatErrorMessage(err);
      setStatusMessage(msg);
      showToast(msg, { type: "error" });
    }
  }

  async function handleDisconnect() {
    connectEpochRef.current += 1;
    await closeActiveTerminal();
    setStatus("disconnected");
    setStatusMessage("已主动断开远端终端会话，可随时一键重连");
  }

  const statusLabel: Record<TerminalConnectionState, string> = {
    preview_unsupported: "纯浏览器预览态",
    gated: "权限受限",
    idle: "未连接",
    connecting: "正在连接…",
    connected: "PTY 已连接",
    exited: "会话已退出",
    disconnected: "已断开",
    revoked: "授权已撤销",
    error: "连接异常",
  };

  return (
    <div className="h-full flex flex-col">
      <div className="between px-4 py-2.5 border-b border-border bg-card text-xs flex-wrap gap-2">
        <div className="flex items-center gap-3 flex-wrap min-w-0">
          <Status online={status === "connected"} label={statusLabel[status]} />
          <span className="mono text-muted-foreground truncate">
            {device.name} · {sessionInfo?.shell ?? device.systemVersion}
            {sessionInfo?.pid ? ` · PID ${sessionInfo.pid}` : ""}
          </span>
          <span className="mono text-muted-foreground">
            {dimensions.cols}×{dimensions.rows}
          </span>
          {!snapshot.activeSession && (
            <span className="rounded-md border border-border px-2 py-0.5 text-[11px] text-muted-foreground">
              独立工具通道 (:48191) · 无需视频会话
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            size="sm"
            variant="secondary"
            disabled={inputDisabled}
            onClick={() => void handleSendCtrlC()}
            title="发送中断信号 (Ctrl+C)"
          >
            Ctrl+C
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={!output}
            onClick={() => setOutput("")}
            title="清空当前输出缓冲"
          >
            <Trash2 size={13} />
            清屏
          </Button>
          {status === "connected" ? (
            <Button size="sm" variant="destructive" onClick={() => void handleDisconnect()}>
              <Power size={13} />
              断开
            </Button>
          ) : (
            <Button
              size="sm"
              variant="primary"
              disabled={!canReconnect}
              title={gate.reason ?? "重新建立远端 PTY 终端会话"}
              onClick={() => void openTerminal()}
            >
              <RotateCcw size={13} />
              重新连接
            </Button>
          )}
        </div>
      </div>

      {statusMessage && status !== "connected" && (
        <div
          role={status === "revoked" || status === "gated" || status === "error" ? "alert" : "status"}
          className={`px-4 py-2.5 text-xs border-b border-border flex items-center justify-between gap-3 ${
            status === "revoked" || status === "gated" || status === "error"
              ? "bg-red-500/10 text-red-600 dark:text-red-400"
              : "bg-amber-500/10 text-amber-700 dark:text-amber-300"
          }`}
        >
          <span className="flex items-center gap-2">
            {status === "revoked" || status === "gated" || status === "error" ? (
              <ShieldAlert size={14} />
            ) : (
              <AlertTriangle size={14} />
            )}
            <span>{statusMessage}</span>
          </span>
          {canReconnect && (
            <Button size="sm" variant="secondary" onClick={() => void openTerminal()}>
              <RotateCcw size={13} />
              一键重连
            </Button>
          )}
        </div>
      )}

      <div
        ref={viewportRef}
        className="terminal mono flex-1 min-h-0"
        onClick={() => {
          if (!inputDisabled) inputRef.current?.focus();
        }}
      >
        <p className="opacity-70 text-xs mb-2">
          {device.name} · {device.systemVersion} · 普通用户态远端 PTY（UTF-8 / Base64 实时流）
        </p>
        {output ? (
          <pre className="m-0 whitespace-pre-wrap break-all font-mono text-[13px] leading-relaxed">
            {output}
          </pre>
        ) : (
          <p className="opacity-60 text-xs">
            {status === "connected"
              ? "PTY 已就绪，请输入命令并按回车发送至目标主机。"
              : statusMessage ?? "等待连接远端终端…"}
          </p>
        )}
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-2 gap-2">
          <span className="select-none">{device.os === "windows" ? "PTY>" : "$"}</span>
          <input
            ref={inputRef}
            aria-label="远端终端命令输入"
            value={cmd}
            disabled={inputDisabled}
            placeholder={
              inputDisabled
                ? statusMessage ?? "终端未连接，输入已禁用"
                : "输入命令按 Enter 发送（UTF-8 Base64 编码）"
            }
            onChange={(e) => setCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.ctrlKey && e.key.toLowerCase() === "c" && !window.getSelection()?.toString()) {
                e.preventDefault();
                void handleSendCtrlC();
              }
            }}
            autoFocus={!inputDisabled}
            spellCheck={false}
          />
          <Button
            type="submit"
            size="sm"
            variant="ghost"
            disabled={inputDisabled}
            title="发送命令"
          >
            <Send size={13} />
          </Button>
        </form>
      </div>
    </div>
  );
}
