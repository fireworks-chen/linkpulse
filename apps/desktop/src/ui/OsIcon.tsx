import { createContext, useContext, useId, useState, type ReactNode } from "react";
import {
  Badge,
  Button,
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogHeader,
  DialogTitle,
  Tabs,
  TabsList,
  TabsTrigger,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  useToast,
} from "./kit";
import { LayoutGroup } from "motion/react";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Monitor,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Tablet,
  X,
  type LucideIcon,
} from "lucide-react";
import { encode as encodeQr } from "uqr";
import { DeviceOsIcon } from "../components/BrandMark";
import { copyTextToClipboard } from "../lib/streamNegotiation";
import {
  DEFAULT_TOOL_CAPABILITIES,
  TOOL_PERMISSION_ALL,
  type AssistCodeMode,
  type AssistCodeTicket,
  type AssistDeviceIdentity,
  type AssistRedeemResponse,
  type AudioCaptureMode,
  type ClientLockStatus,
  type DesktopPreferences,
  type DesktopShortcutBinding,
  type DeviceInfo,
  type DeviceOs,
  type HostCapabilities,
  type HostControlledPeer,
  type HostControlledSnapshot,
  type HostDegradationCode,
  type HostRuntimeStatus,
  type HostSupportLevel,
  type LinkPulsePermission,
  type LocalHostState,
  type MacPermissionStatus,
  type PairedEngineClient,
  type PartnerFavorite,
  type PermissionKind,
  type QualityPreset,
  type RemoteAuthPolicy,
  type SessionGrant,
  type SessionPermission,
  type ToolCapabilities,
  type TrustOrigin,
  type TrustedHostRecord,
  type VirtualDisplayCapability,
  type WakeDeviceResponse,
} from "../types";
import { capabilitiesGate, desktopStore, useDesktopStore } from "./store";
import type { DesktopStoreSnapshot, MockOs, Quality, SessionGrantLike } from "./types";

export function Mark({
  size = 22,
  surface = "dark",
}: {
  size?: number;
  surface?: "dark" | "light";
}) {
  const radius = Math.max(5, Math.round(size * 0.24));
  return (
    <span
      className={`lp-brand-mark ${surface === "light" ? "lp-brand-mark-light" : ""}`}
      style={{
        width: size,
        height: size,
        borderRadius: radius,
      }}
    >
      <Activity size={Math.round(size * 0.6)} strokeWidth={2.2} />
    </span>
  );
}

export function inferControllerOs(
  name: string | null | undefined,
  explicitOs?: DeviceOs | null
): MockOs {
  if (explicitOs) return explicitOs;
  const lower = (name ?? "").toLowerCase();
  if (lower.includes("mac") || lower.includes("imac") || lower.includes("darwin")) {
    return "macos";
  }
  if (lower.includes("iphone") || lower.includes("ipad")) {
    return "ios";
  }
  if (
    lower.includes("android") ||
    lower.includes("xiaomi") ||
    lower.includes("pixel") ||
    lower.includes("huawei") ||
    lower.includes("oppo") ||
    lower.includes("vivo")
  ) {
    return "android";
  }
  return "windows";
}

export interface ConnectedControllerView {
  uuid: string;
  name: string;
  viewOnly: boolean;
  os: MockOs;
}

export interface HostControlledSummary {
  activeSessions: number;
  controllers: ConnectedControllerView[];
  startedAtMs: number | null;
}

/**
 * Single canonical selector merging `store.hostControlled` (authoritative push/pull snapshot)
 * with connected `trustedClients` and `hostStatus` for AppShell, DeviceDetailPage, and AllDevicesPage.
 */
export function selectHostControlledSummary(params: {
  hostControlled?: HostControlledSnapshot | null;
  hostControlledAuthoritative?: boolean;
  fallbackPeers?: HostControlledPeer[] | null;
  fallbackStartedAtMs?: number | null;
  trustedClients?: PairedEngineClient[] | null;
  hostStatus?: HostRuntimeStatus | null;
  localHost?: LocalHostState | null;
}): HostControlledSummary {
  const snap = params.hostControlled;
  const authoritative = Boolean(params.hostControlledAuthoritative && snap);

  // Authoritative 0 from `linkpulse://host-controlled-state` or `get_host_controlled_state()`
  // strictly overrides stale `hostStatus`, `localHost`, `fallbackPeers`, and `trustedClients` so
  // disconnected banners cannot resurrect from lagging mirrors.
  if (authoritative && (snap?.active_sessions ?? 0) <= 0) {
    return { activeSessions: 0, controllers: [], startedAtMs: null };
  }

  const peers = authoritative
    ? snap!.controllers
    : snap && snap.controllers.length > 0
      ? snap.controllers
      : params.fallbackPeers ?? [];

  const byUuid = new Map<string, ConnectedControllerView>();
  for (const peer of peers) {
    byUuid.set(peer.uuid, {
      uuid: peer.uuid,
      name: peer.name.trim() || "远程控制端",
      viewOnly: Boolean(peer.view_only),
      os: inferControllerOs(peer.name, peer.os),
    });
  }
  if (!authoritative || byUuid.size === 0) {
    for (const client of params.trustedClients ?? []) {
      if (!client.connected) continue;
      if (!byUuid.has(client.uuid)) {
        const isViewOnly =
          Boolean(params.hostStatus?.view_only_enforced) ||
          (!client.permission.input_mouse &&
            !client.permission.input_keyboard &&
            !client.permission.input_touch);
        byUuid.set(client.uuid, {
          uuid: client.uuid,
          name: client.name.trim() || "远程控制端",
          viewOnly: isViewOnly,
          os: inferControllerOs(client.name),
        });
      }
    }
  }

  const controllers = Array.from(byUuid.values());
  const activeSessions = authoritative
    ? Math.max(snap!.active_sessions, snap!.controllers.length)
    : Math.max(
        snap?.active_sessions ?? 0,
        params.hostStatus?.active_sessions ?? params.localHost?.active_sessions ?? 0,
        controllers.length
      );
  const startedAtMs =
    activeSessions > 0
      ? authoritative
        ? snap!.started_at_ms ?? null
        : snap?.started_at_ms ?? params.fallbackStartedAtMs ?? null
      : null;

  return { activeSessions, controllers, startedAtMs };
}

export function OsTile({
  os,
  online = true,
  tablet,
  size = "md",
  accent = false,
}: {
  os: MockOs;
  online?: boolean;
  tablet?: boolean;
  size?: "sm" | "md" | "lg";
  accent?: boolean;
}) {
  const Icon = tablet ? Tablet : Smartphone;
  const glyphClass = size === "lg" ? "w-5 h-5" : size === "sm" ? "w-3 h-3" : "w-3.5 h-3.5";
  return (
    <span
      className={`lp-os-tile ${size} ${os} ${online ? "" : "muted"} ${accent ? "accent" : ""}`.trim()}
    >
      {os === "ios" || os === "android" ? (
        <Icon size={size === "lg" ? 20 : size === "sm" ? 12 : 14} />
      ) : (
        <DeviceOsIcon
          os={os}
          active={true}
          offline={!online}
          inheritColor={true}
          className={glyphClass}
        />
      )}
    </span>
  );
}

export function Status({ online, label }: { online: boolean; label?: string }) {
  return (
    <span className={`lp-status-pill ${online ? "lp-status-pill-on" : "lp-status-pill-off"}`}>
      {online && <i className="lp-status-pill-on-dot" aria-hidden="true" />}
      {label || (online ? "在线" : "离线")}
    </span>
  );
}

export function IconButton({
  icon: Icon,
  title,
  onClick,
  active,
  disabled,
}: {
  icon: LucideIcon;
  title: string;
  onClick: () => void;
  active?: boolean;
  disabled?: boolean;
}) {
  return (
    <Button
      type="button"
      variant={active ? "primary" : "circle"}
      size="icon"
      className="!w-8 !h-8"
      title={title}
      aria-label={title}
      aria-pressed={active}
      onClick={onClick}
      disabled={disabled}
    >
      <Icon size={15} />
    </Button>
  );
}

export function CopyButton({ text, title = "复制设备 ID" }: { text: string; title?: string }) {
  const { showToast } = useToast();
  const [copied, setCopied] = useState(false);
  async function copy() {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } else {
      showToast("无法访问剪贴板，请检查权限。", { type: "error" });
    }
  }
  return (
    <IconButton
      title={copied ? "已复制" : title}
      icon={copied ? Check : Copy}
      onClick={() => void copy()}
      active={copied}
    />
  );
}

export function Segment<T extends string>({
  value,
  items,
  onChange,
}: {
  value: T;
  items: readonly T[];
  onChange: (v: T) => void;
}) {
  const id = useId();
  return (
    <LayoutGroup id={id}>
      <Tabs
        value={value}
        onValueChange={(v) => onChange(v as T)}
        appearance="segment"
        className="segment"
      >
        <TabsList>
          {items.map((k) => (
            <TabsTrigger key={k} value={k}>
              {k}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
    </LayoutGroup>
  );
}

export function Sheet({
  title,
  open,
  close,
  size = "sm",
  children,
}: {
  title: string;
  open: boolean;
  close: () => void;
  size?: "sm" | "md" | "lg";
  children: ReactNode;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) close();
      }}
    >
      <DialogContent size={size} className="sheet">
        <DialogClose />
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        <DialogBody>{children}</DialogBody>
      </DialogContent>
    </Dialog>
  );
}

export const qualities = ["流畅", "均衡", "原画"] as const;

export const QUALITY_LABEL_TO_PRESET: Record<Quality, QualityPreset> = {
  流畅: "smooth",
  均衡: "balanced",
  原画: "original",
};

export const PRESET_TO_QUALITY_LABEL: Record<QualityPreset, Quality> = {
  smooth: "流畅",
  balanced: "均衡",
  original: "原画",
};

export function formatId(raw: string) {
  return (
    raw
      .replace(/\D/g, "")
      .slice(0, 9)
      .match(/.{1,3}/g)
      ?.join(" ") ?? ""
  );
}

export function formatSixDigitCode(code: string): string {
  const digits = code.replace(/\D/g, "");
  if (digits.length === 6) {
    return `${digits.slice(0, 3)}-${digits.slice(3)}`;
  }
  return code;
}

export function shortSpki(spki: string | null | undefined): string | null {
  if (!spki) return null;
  const clean = spki.replace(/^spki-/, "");
  if (clean.length <= 14) return clean;
  return `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

export function buildQrSvgPath(payload: string): { size: number; path: string } {
  const qr = encodeQr(payload, { ecc: "M", border: 2 });
  const parts: string[] = [];
  for (let y = 0; y < qr.size; y += 1) {
    for (let x = 0; x < qr.size; x += 1) {
      if (qr.data[y]?.[x]) {
        parts.push(`M${x},${y}h1v1h-1z`);
      }
    }
  }
  return { size: qr.size, path: parts.join("") };
}

export const DEFAULT_DESKTOP_SHORTCUTS: DesktopShortcutBinding[] = [
  { id: "mouse-lock", label: "使用被控端鼠标 / 解锁鼠标", keys: ["Ctrl", "Alt", "Enter"] },
  { id: "privacy-off", label: "被控时解除防窥模式", keys: ["Ctrl", "Alt", "P"] },
  { id: "prev-screen", label: "切换上一个屏幕", keys: ["Ctrl", "Alt", "←"] },
  { id: "next-screen", label: "切换下一个屏幕", keys: ["Ctrl", "Alt", "→"] },
  { id: "fullscreen", label: "远控窗口全屏 / 窗口化", keys: ["Ctrl", "Alt", "F"] },
  { id: "floating-ball", label: "显示 / 隐藏悬浮球", keys: ["Ctrl", "Alt", "G"] },
  { id: "mini-window", label: "进入 / 退出小窗模式", keys: ["Ctrl", "Alt", "U"] },
  { id: "view-control", label: "切换观看 / 操控模式", keys: ["Alt", "Shift", "V"] },
  { id: "toolbar", label: "显示 / 隐藏工具栏", keys: ["Ctrl", "\\"] },
  { id: "annotation", label: "开关批注", keys: ["Alt", "Shift", "D"] },
  { id: "cad", label: "发送 Ctrl+Alt+Delete", keys: [] },
];

export const PERMISSION_ORDER: PermissionKind[] = [
  "screen_recording",
  "accessibility",
  "system_audio",
  "local_network",
];

export const PERMISSION_META: Record<
  PermissionKind,
  { label: string; buttonLabel: string; detail: string; badge: string }
> = {
  screen_recording: {
    label: "屏幕录制",
    buttonLabel: "前往开启录屏权限",
    detail: "ScreenCaptureKit 画面采集必需，缺失时无法向主控端传输画面。",
    badge: "画面必需",
  },
  accessibility: {
    label: "辅助功能",
    buttonLabel: "前往开启辅助功能权限",
    detail: "远程键鼠输入注入必需；缺失时自动降级为 P1 仅观看，授权后可无感升级至 P0 完整控制。",
    badge: "P1 → P0",
  },
  system_audio: {
    label: "系统音频录制",
    buttonLabel: "前往开启系统音频权限",
    detail: "Core Audio 原生桌面音频回传，未授权时画面仍可静音保活。",
    badge: "音频增强",
  },
  local_network: {
    label: "本地网络",
    buttonLabel: "前往开启本地网络权限",
    detail: "局域网 mDNS 设备发现与直连配对所需权限。",
    badge: "局域网直连",
  },
};

export const AUTH_POLICY_OPTIONS: Array<{
  value: RemoteAuthPolicy;
  title: string;
  subtitle: string;
  badge: string;
}> = [
  {
    value: "lan_local_trust",
    title: "局域网本地信任",
    subtitle: "零账号、免部署控制服务器，通过 6 位核验码 / 扫码与 SPKI 证书指纹固定保护局域网直连。",
    badge: "默认",
  },
  {
    value: "same_account_preferred",
    title: "同账号优先（兼容局域网信任）",
    subtitle: "同一账号下的设备可免确认直连，同时保留局域网已配对信任设备的直连能力。",
    badge: "平衡",
  },
  {
    value: "same_account_required",
    title: "仅同账号可远程（强鉴权）",
    subtitle: "所有配对与远程会话均须携带控制服务器签发的同账号信任凭证，拒绝匿名局域网连接。",
    badge: "严格",
  },
];

export function formatSupportLevel(status: HostRuntimeStatus): string {
  switch (status.support_level) {
    case "full_host":
      return status.engine_running ? "P0 完整被控 · 运行中" : "P0 完整被控 · 已就绪";
    case "view_only_host":
      return "P1 仅观看被控（待授辅助功能）";
    case "controller_only_fallback":
      return "仅主控模式";
    case "unsupported":
      return "仅主控模式";
  }
}

export function formatVirtualDisplay(vdisp: VirtualDisplayCapability): string {
  switch (vdisp) {
    case "ready":
      return "SudoVDA 已就绪";
    case "driver_missing":
      return "虚拟屏驱动未就绪";
    case "experimental_opt_in":
      return "实验性虚拟屏（可选）";
    case "unsupported":
      return "物理显示器直采";
  }
}

export function formatAudioCapture(mode: AudioCaptureMode): string {
  switch (mode) {
    case "wasapi_loopback":
      return "WASAPI 系统音环回";
    case "core_audio_process_tap":
      return "Core Audio 原生直采";
    case "unavailable_muted":
      return "静音保活（音频受限）";
    case "disabled":
      return "未启用";
  }
}

export function formatTrustOrigin(origin: TrustOrigin | null | undefined): string {
  switch (origin) {
    case "lan_otp_qr":
      return "局域网扫码 / 信任码";
    case "lan_interactive":
      return "局域网核验码确认";
    case "same_account":
      return "同账号信任";
    default:
      return "局域网发现";
  }
}

export interface DegradationDetail {
  title: string;
  message: string;
  tone: "error" | "warning" | "info";
}

/** Covers all 16 `HostDegradationCode` values (14 legacy + 2 v3 safety codes). */
export function degradationInfo(
  code: HostDegradationCode | null | undefined
): DegradationDetail | null {
  switch (code) {
    case "unsupported_hardware_or_os":
      return {
        title: "仅主控模式运行",
        message:
          "当前设备的芯片或系统版本暂不满足被控基线（如 Intel Mac 或旧版系统），已自动以「仅主控模式」平稳运行，您仍可流畅连接其他主机。",
        tone: "info",
      };
    case "permission_screen_recording":
      return {
        title: "缺少屏幕录制权限",
        message:
          "缺少「屏幕录制」系统权限，暂无法向主控端传输画面。请点击下方按钮直达系统设置授权后点击「重新检测」。",
        tone: "error",
      };
    case "permission_accessibility":
      return {
        title: "已降级为 P1 仅观看模式",
        message:
          "缺少「辅助功能」权限，本机当前自动降级为 P1 仅观看模式。授予辅助功能权限后无需断流即可升级恢复 P0 远程键鼠控制。",
        tone: "warning",
      };
    case "sck_monthly_recheck_required":
      return {
        title: "屏幕采集权限需重新确认",
        message:
          "系统屏幕采集权限已到达周期复核提示，请在系统设置中重新确认勾选瞬连后点击「重新检测」。",
        tone: "warning",
      };
    case "audio_capture_degraded":
      return {
        title: "系统音频采集受限",
        message: "系统音频采集暂不可用，画面串流已自动保持静音畅通运行。",
        tone: "warning",
      };
    case "screen_locked":
      return {
        title: "本机处于锁屏状态",
        message: "本机当前处于锁屏状态，系统限制画面采集；解锁屏幕后将自动恢复。",
        tone: "warning",
      };
    case "no_active_display":
      return {
        title: "未检测到活动显示器",
        message: "未检测到可用活动显示器（如合盖无外接屏），请点亮屏幕或连接显示器。",
        tone: "warning",
      };
    case "service_not_installed":
      return {
        title: "后台被控服务未安装",
        message: "本机后台被控服务尚未安装，请使用瞬连桌面端完整安装包完成一键部署。",
        tone: "error",
      };
    case "service_unavailable":
      return {
        title: "后台被控服务未就绪",
        message: "本机后台被控服务正在启动或未响应，请稍候点击「重新检测」。",
        tone: "warning",
      };
    case "engine_missing":
      return {
        title: "内置串流引擎缺失",
        message: "未检测到内置串流引擎组件，请重新安装瞬连桌面端完整包。",
        tone: "error",
      };
    case "engine_not_running":
      return {
        title: "被控引擎未运行",
        message: "被控串流引擎当前处于休眠或停止状态，开启「本机允许被远程」后将自动拉起。",
        tone: "info",
      };
    case "virtual_display_driver_missing":
      return {
        title: "虚拟显示驱动未就绪",
        message: "未检测到 SudoVDA 虚拟显示驱动，远程连接将使用当前物理显示器分辨率。",
        tone: "warning",
      };
    case "firewall_blocked":
      return {
        title: "防火墙可能拦截串流端口",
        message:
          "本机防火墙可能拦截了局域网串流端口（48184 / 48189 / 48191 / 48210），建议放行瞬连入站规则。",
        tone: "warning",
      };
    case "codec_fallback_hevc":
      return {
        title: "硬件编码已回退至 HEVC",
        message: "当前显卡暂不支持更高阶编码格式，已自动平滑回退至硬件 HEVC 4:2:0。",
        tone: "info",
      };
    case "engine_upgrade_required":
      return {
        title: "内置串流引擎需要升级",
        message: "当前内置串流引擎版本过旧，请更新瞬连桌面端完整包以恢复全部安全与编解码能力。",
        tone: "error",
      };
    case "engine_isolated_after_revoke_failure":
      return {
        title: "撤权安全隔离已触发",
        message:
          "由于撤销已配对客户端授权时底层引擎未确认生效，系统已自动隔离被控串流服务以确保安全。请检查运行态后点击「重新检测」。",
        tone: "error",
      };
    default:
      return null;
  }
}

export function isHostControllerOnly(status: HostRuntimeStatus | null | undefined): boolean {
  if (!status) return false;
  return (
    status.support_level === "unsupported" ||
    status.support_level === "controller_only_fallback" ||
    status.degradation === "unsupported_hardware_or_os"
  );
}

function parseResolutionPair(raw: string | undefined): [number, number] {
  if (!raw) return [1920, 1080];
  const m = raw.match(/(\d{3,5})\s*[x×]\s*(\d{3,5})/i);
  if (!m) return [1920, 1080];
  return [Number(m[1]) || 1920, Number(m[2]) || 1080];
}

/**
 * Derives truthful **host capability** (`HostCapabilities`) for `capabilitiesGate(hostCaps, grant)`
 * strictly separated from authorization (`SessionGrant`):
 * - Local host (`is_self`) reads directly from real `hostRuntimeStatus.capabilities`.
 * - Remote devices prefer live `/lp/v1/info` `device.host_capabilities`, falling back to
 *   authenticated `device.lan_ctrl_port` / `trustedHost.lan_ctrl_port` (NEVER `device.probe_port`).
 */
export function deriveTargetHostCapabilities(
  device: DeviceInfo | null | undefined,
  store: DesktopStoreSnapshot,
  hostStatusOverride?: HostRuntimeStatus | null,
  _grantOverride?: SessionGrant | null
): HostCapabilities | null {
  if (!device) return null;
  if (device.is_self) {
    return (hostStatusOverride ?? store.hostRuntimeStatus)?.capabilities ?? null;
  }

  const trustedHost = store.trustedHosts.find((h) => h.device_id === device.device_id);
  const activeOnTarget =
    store.activeSession?.target_device_id === device.device_id ? store.activeSession : null;

  const liveCaps = device.host_capabilities ?? null;
  const resolvedLanCtrlPort =
    (liveCaps?.lan_ctrl_port && liveCaps.lan_ctrl_port > 0 ? liveCaps.lan_ctrl_port : null) ??
    (device.lan_ctrl_port && device.lan_ctrl_port > 0 ? device.lan_ctrl_port : null) ??
    (trustedHost?.lan_ctrl_port && trustedHost.lan_ctrl_port > 0
      ? trustedHost.lan_ctrl_port
      : null) ??
    0;

  if (liveCaps) {
    const liveTools: ToolCapabilities = liveCaps.tools
      ? { ...DEFAULT_TOOL_CAPABILITIES, ...liveCaps.tools }
      : { ...DEFAULT_TOOL_CAPABILITIES };
    return {
      ...liveCaps,
      support_level:
        device.allow_remote === false
          ? "controller_only_fallback"
          : activeOnTarget?.view_only && liveCaps.support_level === "full_host"
            ? "view_only_host"
            : liveCaps.support_level,
      lan_ctrl_port: resolvedLanCtrlPort,
      tools: liveTools,
    };
  }

  const supportLevel: HostSupportLevel =
    device.allow_remote === false
      ? "controller_only_fallback"
      : activeOnTarget?.view_only
        ? "view_only_host"
        : "full_host";

  const [maxWidth, maxHeight] = parseResolutionPair(device.capabilities?.max_resolution);
  const hasLiveBus = resolvedLanCtrlPort > 0;

  const tools: ToolCapabilities = hasLiveBus
    ? {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
      }
    : { ...DEFAULT_TOOL_CAPABILITIES };

  return {
    contract_version: 1,
    support_level: supportLevel,
    virtual_display:
      device.os === "windows"
        ? device.capabilities?.virtual_display
          ? "ready"
          : "driver_missing"
        : "unsupported",
    audio_capture:
      device.os === "windows"
        ? "wasapi_loopback"
        : device.os === "macos"
          ? "core_audio_process_tap"
          : "disabled",
    codecs: device.capabilities?.codecs ?? ["hevc", "h264"],
    supports_hevc_10bit: Boolean(device.capabilities?.codecs?.includes("hevc")),
    supports_av1: Boolean(device.capabilities?.codecs?.includes("av1")),
    supports_yuv444: Boolean(device.capabilities?.chroma_444),
    supports_sas: device.os === "windows",
    supports_per_client_virtual_display: Boolean(
      device.os === "windows" && device.capabilities?.virtual_display
    ),
    max_width: maxWidth,
    max_height: maxHeight,
    max_fps: device.capabilities?.max_fps ?? 60,
    stream_http_port: device.apollo_http_port ?? trustedHost?.stream_http_port ?? 48189,
    stream_https_port: device.apollo_https_port ?? trustedHost?.stream_https_port ?? 48184,
    lan_ctrl_port: resolvedLanCtrlPort,
    rtsp_port: 48210,
    tools,
  };
}

/**
 * Resolves the effective authorization grant for UI gating, separating **host capability**
 * from **authorization**:
 * - Uses explicit `grantOverride` or matching `store.activeGrant` when present.
 * - For paired/trusted LAN hosts (which authenticate over mTLS `:48191` without a cloud
 *   `SessionGrant`), supplies a local LAN paired-host authorization scope so `:48191` tools
 *   unlock in the UI (the host's `SessionAuthority` still enforces persisted `TrustStore` caps).
 * - Returns `null` for unpaired hosts so `capabilitiesGate(caps, null)` remains strictly fail-closed.
 */
export function resolveTargetSessionGrant(
  device: DeviceInfo | null | undefined,
  store: DesktopStoreSnapshot,
  grantOverride?: (SessionGrantLike & { target_device_id?: string }) | null
): SessionGrantLike | null {
  if (!device) return null;
  if (grantOverride !== undefined) {
    if (!grantOverride) return null;
    return !grantOverride.target_device_id || grantOverride.target_device_id === device.device_id
      ? grantOverride
      : null;
  }
  if (store.activeGrant?.target_device_id === device.device_id) {
    return store.activeGrant;
  }
  if (device.is_self || device.allow_remote === false) {
    return null;
  }
  const trustedHost = store.trustedHosts.find((h) => h.device_id === device.device_id);
  const isPairedTrustedHost = Boolean(device.is_trusted || trustedHost);
  if (!isPairedTrustedHost) {
    return null;
  }
  const hasBus = Boolean(
    device.host_capabilities?.tools?.bus_tls_h2 ||
      (device.host_capabilities?.lan_ctrl_port ?? 0) > 0 ||
      (device.lan_ctrl_port ?? 0) > 0 ||
      (trustedHost?.lan_ctrl_port ?? 0) > 0
  );
  if (!hasBus) {
    return null;
  }
  const activeOnTarget =
    store.activeSession?.target_device_id === device.device_id ? store.activeSession : null;
  return {
    expires_at: "",
    revoked: false,
    allowed_permissions: {
      view: true,
      input: !activeOnTarget?.view_only,
      tools: { ...TOOL_PERMISSION_ALL },
    },
  };
}

export interface DesktopUiContextValue {
  rawDevices: DeviceInfo[];
  getRawDevice: (deviceId: string) => DeviceInfo | undefined;
  preferVirtualDisplay: boolean;
  setPreferVirtualDisplay: (enabled: boolean) => void;
  hostStatusState: HostRuntimeStatus | null;
  hostControlledPeers?: HostControlledPeer[];
  hostControlledSinceMs?: number | null;
  outboundSessionSinceMs?: number | null;
  authPolicyState: RemoteAuthPolicy;
  qualityPresetState: QualityPreset;
  trustedClientsState: PairedEngineClient[];
  trustedHostsState: TrustedHostRecord[];
  favoritesState: PartnerFavorite[];
  remarksState: Record<string, string>;
  assistIdentityState: AssistDeviceIdentity | null;
  assistTicketState: AssistCodeTicket | null;
  desktopPrefsState: DesktopPreferences | null;
  clientLockState: ClientLockStatus | null;
  lanPairModal: { open: boolean; tab: "share" | "redeem"; targetAddr?: string };
  openLanPairModal: (tab?: "share" | "redeem", targetAddr?: string) => void;
  closeLanPairModal: () => void;
  lanPairIncomingHidden: boolean;
  setLanPairIncomingHidden: (hidden: boolean) => void;
  refreshDevicesList: () => Promise<void>;
  refreshTrustedLists: () => Promise<void>;
  recheckHostStatus: () => Promise<HostRuntimeStatus | null>;
  toggleAllowRemote: (allow: boolean) => Promise<void>;
  selectQualityPreset: (quality: QualityPreset) => Promise<void>;
  selectAuthPolicy: (policy: RemoteAuthPolicy) => Promise<void>;
  updateServerUrl: (url: string) => Promise<void>;
  syncAuthAndHydrate: () => Promise<void>;
  wakeDevice: (deviceId: string) => Promise<WakeDeviceResponse>;
  saveDeviceRemark: (deviceId: string, remark: string) => Promise<void>;
  clearDeviceRemark: (deviceId: string) => Promise<void>;
  addPartnerFavorite: (
    fav: Omit<PartnerFavorite, "added_at"> & { added_at?: string }
  ) => Promise<void>;
  removePartnerFavorite: (deviceId: string) => Promise<void>;
  updateTrustedClientPerm: (
    uuid: string,
    permission: LinkPulsePermission,
    alwaysUseVirtualDisplay: boolean
  ) => Promise<void>;
  revokeTrustedClient: (uuid: string) => Promise<void>;
  removeTrustedHostRecord: (deviceId: string) => Promise<void>;
  disconnectActiveHostSession: (uuid?: string | null) => Promise<void>;
  openHostPermissionSettings: (kind: PermissionKind) => Promise<void>;
  macPermissionState?: MacPermissionStatus | null;
  openMacPermissionModal?: (opts?: {
    autoRequest?: boolean;
    enableAllowRemoteOnConfirm?: boolean;
  }) => void;
  refreshMacPermissionStatus?: () => Promise<MacPermissionStatus | null>;
  requestMacPermissionAction?: (
    kinds?: PermissionKind[],
    openSettings?: boolean
  ) => Promise<MacPermissionStatus | null>;
  relaunchDesktopApp?: () => Promise<void>;
  updateAssistConfig: (allowAssist: boolean, codeMode: AssistCodeMode) => Promise<void>;
  createAssistCodeTicket: (
    allowedPermissions?: SessionPermission,
    maxDurationSecs?: number
  ) => Promise<AssistCodeTicket>;
  revokeAssistCodeTicket: (assistId: string) => Promise<void>;
  redeemAssistCode: (nineDigitCode: string, tempCode: string) => Promise<AssistRedeemResponse>;
  updateDesktopPrefs: (patch: Partial<DesktopPreferences>) => Promise<void>;
  setClientLockPassword: (password: string) => Promise<void>;
  verifyClientLockPassword: (password: string) => Promise<boolean>;
  clearClientLockPassword: (currentPassword: string) => Promise<void>;
  lockClientNow: () => Promise<void>;
  connectToDevice: (
    deviceId: string,
    opts?: { viewOnly?: boolean; grant?: SessionGrant | null }
  ) => Promise<void>;
  retryLastConnection: () => Promise<void>;
  sendCtrlAltDel: () => Promise<void>;
}

export const DesktopUiContext = createContext<DesktopUiContextValue | null>(null);

export function useDesktopUi(): DesktopUiContextValue {
  const ctx = useContext(DesktopUiContext);
  if (!ctx) {
    throw new Error("useDesktopUi must be used inside DesktopUiContext.Provider");
  }
  return ctx;
}

/** Admin Surface ①: Host runtime degradation banner with `recheckHost` & diagnostic notices. */
export function HostDegradationBanner({
  onOpenSecuritySettings,
}: {
  onOpenSecuritySettings?: () => void;
}) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [rechecking, setRechecking] = useState(false);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const degradation = degradationInfo(hostStatus?.degradation);
  const missingPerms = hostStatus?.missing_permissions ?? [];
  const lowPowerModeEnabled = Boolean(hostStatus?.low_power_mode_enabled);
  const topAlertNotice = store.notices.find((n) => n.tone === "error" || n.tone === "warning");

  if (!degradation && missingPerms.length === 0 && !lowPowerModeEnabled && !topAlertNotice) {
    return null;
  }

  const handleRecheck = async () => {
    setRechecking(true);
    try {
      await ui.recheckHostStatus();
    } finally {
      setRechecking(false);
    }
  };

  return (
    <div className="flex flex-col gap-3 mb-5">
      {(degradation || missingPerms.length > 0) && (
        <div
          role={degradation?.tone === "error" ? "alert" : "status"}
          className="rounded-[18px] border px-5 py-4 flex flex-col gap-2.5"
          style={{
            borderColor:
              degradation?.tone === "error"
                ? "var(--lp-danger-border)"
                : "var(--lp-hairline)",
            background: "var(--lp-canvas)",
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              {degradation?.tone === "error" ? (
                <ShieldAlert size={17} className="error shrink-0" />
              ) : (
                <AlertTriangle size={17} style={{ color: "var(--blue)" }} className="shrink-0" />
              )}
              <b className="truncate">
                {degradation?.title ?? "本机系统权限待确认"}
              </b>
              {hostStatus && (
                <Badge variant={degradation?.tone === "error" ? "destructive" : "secondary"}>
                  {formatSupportLevel(hostStatus)}
                </Badge>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {onOpenSecuritySettings && (
                <Button size="sm" variant="ghost" onClick={onOpenSecuritySettings}>
                  诊断与权限
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                loading={rechecking}
                loadingText="检测中…"
                onClick={() => void handleRecheck()}
              >
                <RefreshCw size={13} />
                重新检测
              </Button>
            </div>
          </div>
          <p className="meta leading-relaxed">
            {degradation?.message ?? hostStatus?.summary ?? "检测到本机缺少系统授权，请前往系统设置确认。"}
          </p>
          {missingPerms.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {missingPerms.map((kind) => (
                <Button
                  key={kind}
                  size="sm"
                  variant="primary"
                  onClick={() => void ui.openHostPermissionSettings(kind)}
                >
                  <ExternalLink size={13} />
                  {PERMISSION_META[kind].buttonLabel}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}

      {lowPowerModeEnabled && (
        <div
          role="status"
          data-testid="host-low-power-mode-banner"
          className="rounded-[18px] border px-5 py-3.5 flex flex-col gap-1.5"
          style={{
            borderColor: "var(--lp-hairline)",
            background: "var(--lp-canvas)",
          }}
        >
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <AlertTriangle size={16} style={{ color: "var(--blue)" }} className="shrink-0" />
            <b className="truncate">系统已开启低电量模式</b>
            <Badge variant="secondary">性能提示</Badge>
          </div>
          <p className="meta leading-relaxed">
            当前主机启用了低电量模式，系统可能会限制硬件编码与屏幕采集调度频率。此提示不会阻止远程连接，建议在系统「电池」设置中关闭低电量模式以获得最佳流畅度。
          </p>
        </div>
      )}

      {topAlertNotice && (
        <div
          role={topAlertNotice.tone === "error" ? "alert" : "status"}
          className="rounded-[18px] border px-5 py-3.5 flex items-center justify-between gap-3"
          style={{
            borderColor:
              topAlertNotice.tone === "error"
                ? "var(--lp-danger-border)"
                : "var(--lp-hairline)",
            background: "var(--lp-canvas)",
          }}
        >
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <b className={topAlertNotice.tone === "error" ? "error" : ""}>
                {topAlertNotice.title}
              </b>
              <small className="mono">
                {new Date(topAlertNotice.timestamp).toLocaleTimeString("zh-CN", {
                  hour: "2-digit",
                  minute: "2-digit",
                  second: "2-digit",
                })}
              </small>
            </div>
            <p className="meta break-words mt-0.5">{topAlertNotice.message}</p>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <CopyButton text={topAlertNotice.message} title="复制诊断信息" />
            <IconButton
              icon={X}
              title="关闭诊断提示"
              onClick={() => desktopStore.dismissNotice(topAlertNotice.id)}
            />
          </div>
        </div>
      )}
    </div>
  );
}

/** Active native Metal/D3D11 GPU session summary bar (never renders WebView DesktopScene). */
export function ActiveNativeSessionBar() {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [stopping, setStopping] = useState(false);
  const [sendingSas, setSendingSas] = useState(false);

  const session = store.activeSession;
  if (!session) return null;

  const targetRaw = ui.getRawDevice(session.target_device_id);
  const targetName =
    ui.remarksState[session.target_device_id]?.trim() ||
    targetRaw?.name ||
    session.target_device_id;
  const targetCaps = deriveTargetHostCapabilities(targetRaw, store, ui.hostStatusState);
  const targetGrant = resolveTargetSessionGrant(targetRaw, store);
  const gates = capabilitiesGate(targetCaps, targetGrant);

  const backendLabel =
    session.backend === "macos_metal_video_toolbox"
      ? "Metal + VideoToolbox 原生 GPU 窗口"
      : session.backend === "windows_d3d11_hardware"
        ? "D3D11 硬件解码原生 GPU 窗口"
        : "纯浏览器预览会话";

  const handleStop = async () => {
    setStopping(true);
    try {
      await desktopStore.stopSession();
    } finally {
      setStopping(false);
    }
  };

  const handleSas = async () => {
    setSendingSas(true);
    try {
      await ui.sendCtrlAltDel();
    } finally {
      setSendingSas(false);
    }
  };

  return (
    <div
      role="status"
      className="rounded-[18px] border px-5 py-3.5 mb-5 flex flex-wrap items-center justify-between gap-3"
      style={{
        borderColor: "var(--lp-hairline)",
        background: "var(--lp-canvas)",
      }}
    >
      <div className="flex items-center gap-3 min-w-0">
        <Monitor size={18} style={{ color: "var(--green)" }} className="shrink-0" />
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <b className="truncate">正在远控：{targetName}</b>
            <Badge variant="success">{backendLabel}</Badge>
            <Badge variant="secondary">{session.view_only ? "仅观看" : "完整控制"}</Badge>
            {session.virtual_display && <Badge variant="info">虚拟屏</Badge>}
            {store.connection?.stage === "recovering" && (
              <Badge variant="warning">网络波动 · 恢复中</Badge>
            )}
          </div>
          {store.connection?.message && (
            <small className="block mt-0.5 truncate">{store.connection.message}</small>
          )}
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <Tooltip>
          <TooltipTrigger asChild>
            <span>
              <Button
                size="sm"
                variant="secondary"
                disabled={!gates.sendSas.enabled || sendingSas}
                loading={sendingSas}
                title={gates.sendSas.reason ?? "向目标主机发送 Ctrl+Alt+Del"}
                onClick={() => void handleSas()}
              >
                发送 Ctrl+Alt+Del
              </Button>
            </span>
          </TooltipTrigger>
          {!gates.sendSas.enabled && gates.sendSas.reason && (
            <TooltipContent glass>{gates.sendSas.reason}</TooltipContent>
          )}
        </Tooltip>
        <Button
          size="sm"
          variant="destructive"
          loading={stopping}
          loadingText="断开中…"
          onClick={() => void handleStop()}
        >
          <Power size={14} />
          断开会话
        </Button>
      </div>
    </div>
  );
}

/** Admin Surface ① (Full Card): Host runtime status + 16 degradation codes + active sessions. */
export function HostDiagnosticsPanel() {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [rechecking, setRechecking] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const degradation = degradationInfo(hostStatus?.degradation);
  const activeSessions = selectHostControlledSummary({
    hostControlled: store.hostControlled,
    hostControlledAuthoritative: store.hostControlledAuthoritative,
    fallbackPeers: ui.hostControlledPeers,
    fallbackStartedAtMs: ui.hostControlledSinceMs,
    trustedClients: ui.trustedClientsState,
    hostStatus,
    localHost: store.localHost,
  }).activeSessions;
  const codecsLabel = hostStatus?.capabilities.codecs.length
    ? hostStatus.capabilities.codecs.map((c) => c.toUpperCase()).join(" / ")
    : "HEVC / H264";

  const handleRecheck = async () => {
    setRechecking(true);
    try {
      await ui.recheckHostStatus();
    } finally {
      setRechecking(false);
    }
  };

  const handleDisconnectAll = async () => {
    setDisconnecting(true);
    try {
      await ui.disconnectActiveHostSession(null);
    } finally {
      setDisconnecting(false);
    }
  };

  return (
    <div className="grouped">
      <div className="between">
        <div className="flex items-center gap-2 min-w-0">
          <Status
            online={Boolean(hostStatus?.engine_running)}
            label={hostStatus ? formatSupportLevel(hostStatus) : "待检测"}
          />
          {hostStatus?.host_spki_sha256 && (
            <small className="mono truncate">指纹 {shortSpki(hostStatus.host_spki_sha256)}</small>
          )}
        </div>
        <Button
          size="sm"
          variant="secondary"
          loading={rechecking}
          loadingText="检测中…"
          onClick={() => void handleRecheck()}
        >
          <RefreshCw size={13} />
          重新检测
        </Button>
      </div>

      <div className="px-4 py-3 flex flex-col gap-3">
        <p className="meta">
          {hostStatus?.summary || "正在检测本机硬件编码、虚拟显示与系统权限状态…"}
        </p>

        {hostStatus && (
          <div className="grid grid-cols-2 gap-2">
            <div
              className="rounded-lg border px-3 py-2 flex flex-col gap-0.5"
              style={{ borderColor: "var(--line)", background: "var(--tint)" }}
            >
              <small>虚拟显示</small>
              <span>{formatVirtualDisplay(hostStatus.capabilities.virtual_display)}</span>
            </div>
            <div
              className="rounded-lg border px-3 py-2 flex flex-col gap-0.5"
              style={{ borderColor: "var(--line)", background: "var(--tint)" }}
            >
              <small>系统音频</small>
              <span>{formatAudioCapture(hostStatus.capabilities.audio_capture)}</span>
            </div>
            <div
              className="rounded-lg border px-3 py-2 flex flex-col gap-0.5"
              style={{ borderColor: "var(--line)", background: "var(--tint)" }}
            >
              <small>硬件编码</small>
              <span className="mono truncate">
                {hostStatus.capabilities.gpu_adapter || codecsLabel}
              </span>
            </div>
            <div
              className="rounded-lg border px-3 py-2 flex flex-col gap-0.5"
              style={{ borderColor: "var(--line)", background: "var(--tint)" }}
            >
              <small>串流与控制端口</small>
              <span className="mono">
                {hostStatus.capabilities.stream_http_port} /{" "}
                {hostStatus.capabilities.stream_https_port} · :{hostStatus.capabilities.lan_ctrl_port}
              </span>
            </div>
          </div>
        )}

        {degradation && (
          <div
            role={degradation.tone === "error" ? "alert" : "status"}
            className="rounded-lg border px-3 py-2.5 flex flex-col gap-1"
            style={{
              borderColor:
                degradation.tone === "error"
                  ? "color-mix(in srgb, var(--red) 35%, var(--line))"
                  : "color-mix(in srgb, var(--blue) 30%, var(--line))",
              background: "var(--tint)",
            }}
          >
            <b className={degradation.tone === "error" ? "error" : ""}>{degradation.title}</b>
            <p className="meta leading-relaxed">{degradation.message}</p>
          </div>
        )}

        {hostStatus?.low_power_mode_enabled && (
          <div
            role="status"
            data-testid="host-low-power-mode-advisory"
            className="rounded-lg border px-3 py-2.5 flex flex-col gap-1"
            style={{
              borderColor: "color-mix(in srgb, var(--blue) 30%, var(--line))",
              background: "var(--tint)",
            }}
          >
            <b>低电量模式性能提示</b>
            <p className="meta leading-relaxed">
              主机当前处于低电量模式，可能影响高帧率串流调度，但不阻止远程连接。
            </p>
          </div>
        )}

        {activeSessions > 0 && (
          <div className="between pt-1">
            <span style={{ color: "var(--green)" }}>
              当前有 {activeSessions} 个活跃远端连接正在访问本机
            </span>
            <Button
              size="sm"
              variant="destructive"
              loading={disconnecting}
              loadingText="断开中…"
              onClick={() => void handleDisconnectAll()}
            >
              断开当前远程
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

/** Admin Surface ②: macOS TCC 4-permission guide card with P1 → P0 status guidance. */
export function TccPermissionsCard() {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [rechecking, setRechecking] = useState(false);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const missingSet = new Set<PermissionKind>(hostStatus?.missing_permissions ?? []);
  if (
    hostStatus?.degradation === "permission_screen_recording" ||
    hostStatus?.degradation === "sck_monthly_recheck_required"
  ) {
    missingSet.add("screen_recording");
  }
  if (hostStatus?.degradation === "permission_accessibility") {
    missingSet.add("accessibility");
  }

  const isP1ViewOnly =
    hostStatus?.support_level === "view_only_host" ||
    hostStatus?.view_only_enforced ||
    missingSet.has("accessibility");
  const isP0Ready = hostStatus?.support_level === "full_host" && missingSet.size === 0;

  const handleRecheck = async () => {
    setRechecking(true);
    try {
      await ui.recheckHostStatus();
    } finally {
      setRechecking(false);
    }
  };

  return (
    <div className="grouped">
      <div className="between">
        <div className="flex items-center gap-2 min-w-0">
          {isP0Ready ? (
            <ShieldCheck size={16} style={{ color: "var(--green)" }} className="shrink-0" />
          ) : (
            <AlertTriangle size={16} style={{ color: "var(--blue)" }} className="shrink-0" />
          )}
          <span className="truncate">
            {isP1ViewOnly
              ? "P1 → P0 升级引导：当前为仅观看模式，授予「辅助功能」后无需断流即可恢复完整键鼠控制"
              : missingSet.size > 0
                ? `尚缺 ${missingSet.size} 项系统权限，授权后点击重新检测生效`
                : "P0 完整被控就绪 · 四项系统权限均已正常"}
          </span>
        </div>
        <Button
          size="sm"
          variant="secondary"
          loading={rechecking}
          loadingText="检测中…"
          onClick={() => void handleRecheck()}
        >
          <RefreshCw size={13} />
          重新检测
        </Button>
      </div>

      {PERMISSION_ORDER.map((kind) => {
        const meta = PERMISSION_META[kind];
        const missing = missingSet.has(kind);
        return (
          <div key={kind} className="between gap-3 py-2.5 px-4">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                {missing ? (
                  <ShieldAlert size={14} className="error shrink-0" />
                ) : (
                  <CheckCircle2 size={14} style={{ color: "var(--green)" }} className="shrink-0" />
                )}
                <b>{meta.label}</b>
                <Badge variant={missing ? "warning" : "secondary"}>
                  {missing ? "待授权" : meta.badge}
                </Badge>
              </div>
              <small className="block mt-0.5 leading-relaxed">{meta.detail}</small>
            </div>
            <Button
              size="sm"
              variant={missing ? "primary" : "secondary"}
              onClick={() => void ui.openHostPermissionSettings(kind)}
            >
              <ExternalLink size={13} />
              {missing ? meta.buttonLabel : "打开系统设置"}
            </Button>
          </div>
        );
      })}
    </div>
  );
}
