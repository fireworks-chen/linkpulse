import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  classifyPermissionPreset,
  FULL_CONTROL_PERMISSION,
  VIEW_ONLY_PERMISSION,
  type AudioCaptureMode,
  type HostDegradationCode,
  type HostRuntimeStatus,
  type LinkPulsePermission,
  type LocalHostState,
  type PairedEngineClient,
  type PermissionKind,
  type RemoteAuthPolicy,
  type TrustedHostRecord,
  type VirtualDisplayCapability,
} from "../types";

interface SettingsDialogProps {
  open: boolean;
  hostState: LocalHostState;
  hostRuntimeStatus: HostRuntimeStatus | null;
  effectiveAllowRemote?: boolean;
  togglingAllowRemote?: boolean;
  trustedClients: PairedEngineClient[];
  trustedHosts: TrustedHostRecord[];
  authPolicy: RemoteAuthPolicy;
  serverUrl: string;
  onToggleAllowRemote: () => void;
  onRecheckHost: () => Promise<void>;
  onRefreshTrustedClients: () => Promise<void>;
  onUpdateClientPermission: (
    uuid: string,
    permission: LinkPulsePermission,
    alwaysUseVirtualDisplay: boolean
  ) => Promise<void>;
  onRevokeClient: (uuid: string) => Promise<void>;
  onRemoveTrustedHost: (deviceId: string) => Promise<void>;
  onDisconnectHostSession: (uuid: string | null) => Promise<void>;
  onOpenPermissionSettings: (kind: PermissionKind) => Promise<void>;
  onSaveServerUrl: (url: string) => Promise<void>;
  onClose: () => void;
}

const PERMISSION_LABELS: Record<PermissionKind, string> = {
  screen_recording: "前往开启录屏权限",
  accessibility: "前往开启辅助功能权限",
  system_audio: "前往开启系统音频权限",
  local_network: "前往开启本地网络权限",
};

function formatSupportLevel(status: HostRuntimeStatus): string {
  switch (status.support_level) {
    case "full_host":
      return status.engine_running ? "完整被控 · 运行中" : "完整被控 · 已就绪";
    case "view_only_host":
      return "仅观看被控（待授辅助功能）";
    case "controller_only_fallback":
      return "仅主控模式";
    case "unsupported":
      return "仅主控模式";
  }
}

function formatVirtualDisplay(vdisp: VirtualDisplayCapability): string {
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

function formatAudioCapture(mode: AudioCaptureMode): string {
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

function degradationHint(code: HostDegradationCode | null | undefined): string | null {
  switch (code) {
    case "unsupported_hardware_or_os":
      return "当前设备的芯片或系统版本暂不满足被控基线（如 Intel Mac 或旧版系统），已自动以「仅主控模式」平稳运行，您仍可流畅连接其他主机。";
    case "permission_screen_recording":
      return "缺少「屏幕录制」系统权限，暂无法向主控端传输画面。点击下方按钮直达系统设置授权后重新检测即可。";
    case "permission_accessibility":
      return "缺少「辅助功能」权限，本机当前自动降级为仅观看模式。授权后无需断流即可恢复远程键鼠控制。";
    case "sck_monthly_recheck_required":
      return "系统屏幕采集权限需要重新确认，请在系统设置中重新勾选瞬连后点击「重新检测」。";
    case "audio_capture_degraded":
      return "系统音频采集暂不可用，画面串流已自动保持静音畅通运行。";
    case "screen_locked":
      return "本机当前处于锁屏状态，系统限制画面采集；解锁屏幕后将自动恢复。";
    case "no_active_display":
      return "未检测到可用活动显示器（如合盖无外接屏），请点亮屏幕或连接显示器。";
    case "service_not_installed":
      return "本机后台被控服务尚未安装，请使用瞬连桌面端完整安装包完成一键部署。";
    case "service_unavailable":
      return "本机后台被控服务正在启动或未响应，请稍候点击「重新检测」。";
    case "engine_missing":
      return "未检测到内置串流引擎组件，请重新安装瞬连桌面端完整包。";
    case "engine_not_running":
      return "被控串流引擎当前处于休眠或停止状态，开启「允许本机被远程」后将自动拉起。";
    case "virtual_display_driver_missing":
      return "未检测到 SudoVDA 虚拟显示驱动，远程连接将使用当前物理显示器分辨率。";
    case "firewall_blocked":
      return "本机防火墙可能拦截了局域网串流端口（48184 / 48189 / 48210），建议放行瞬连入站规则。";
    case "codec_fallback_hevc":
      return "当前显卡暂不支持更高阶编码格式，已自动平滑回退至硬件 HEVC 4:2:0。";
    default:
      return null;
  }
}

function formatAuthPolicyBanner(policy: RemoteAuthPolicy): {
  title: string;
  subtitle: string;
} {
  switch (policy) {
    case "lan_local_trust":
      return {
        title: "当前：局域网本地信任模式 · 后续支持同账号鉴权",
        subtitle: "零账号、免部署服务器，基于 6 位核验码 / 扫码与证书指纹固定保护每一条连接",
      };
    case "same_account_preferred":
      return {
        title: "当前：同账号优先 · 兼容局域网本地信任",
        subtitle: "同账号设备自动免确认直连，局域网内已信任设备仍保持可用",
      };
    case "same_account_required":
      return {
        title: "当前：仅同账号可远程（强鉴权）",
        subtitle: "所有配对与远程会话均需携带控制服务器签发的同账号信任凭证",
      };
  }
}

function shortSpki(spki: string | null | undefined): string | null {
  if (!spki) return null;
  const raw = spki.replace(/^spki-/, "");
  if (raw.length <= 12) return raw;
  return `${raw.slice(0, 6)}…${raw.slice(-6)}`;
}

export function SettingsDialog({
  open,
  hostState,
  hostRuntimeStatus,
  effectiveAllowRemote,
  togglingAllowRemote = false,
  trustedClients,
  trustedHosts,
  authPolicy,
  serverUrl,
  onToggleAllowRemote,
  onRecheckHost,
  onRefreshTrustedClients,
  onUpdateClientPermission,
  onRevokeClient,
  onRemoveTrustedHost,
  onDisconnectHostSession,
  onOpenPermissionSettings,
  onSaveServerUrl,
  onClose,
}: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [serverDraft, setServerDraft] = useState(serverUrl);
  const [savingServer, setSavingServer] = useState(false);
  const [recheckingHost, setRecheckingHost] = useState(false);
  const [trustSectionOpen, setTrustSectionOpen] = useState(true);
  const [busyClientId, setBusyClientId] = useState<string | null>(null);
  const [refreshingClients, setRefreshingClients] = useState(false);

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
    } finally {
      setSavingServer(false);
    }
  };

  const handleRecheckHost = async () => {
    setRecheckingHost(true);
    try {
      await onRecheckHost();
    } finally {
      setRecheckingHost(false);
    }
  };

  const handleRefreshClients = async () => {
    setRefreshingClients(true);
    try {
      await onRefreshTrustedClients();
    } finally {
      setRefreshingClients(false);
    }
  };

  const handleClientPreset = async (client: PairedEngineClient, mode: "full" | "view") => {
    setBusyClientId(client.uuid);
    try {
      const nextPerm = mode === "full" ? FULL_CONTROL_PERMISSION : VIEW_ONLY_PERMISSION;
      await onUpdateClientPermission(client.uuid, nextPerm, client.always_use_virtual_display);
    } finally {
      setBusyClientId(null);
    }
  };

  const handleRevoke = async (uuid: string) => {
    setBusyClientId(uuid);
    try {
      await onRevokeClient(uuid);
    } finally {
      setBusyClientId(null);
    }
  };

  const permissionActions: PermissionKind[] = (() => {
    if (!hostRuntimeStatus) return [];
    const list = [...hostRuntimeStatus.missing_permissions];
    if (
      (hostRuntimeStatus.degradation === "permission_screen_recording" ||
        hostRuntimeStatus.degradation === "sck_monthly_recheck_required") &&
      !list.includes("screen_recording")
    ) {
      list.push("screen_recording");
    }
    if (
      hostRuntimeStatus.degradation === "permission_accessibility" &&
      !list.includes("accessibility")
    ) {
      list.push("accessibility");
    }
    return list;
  })();

  const degradationMessage = degradationHint(hostRuntimeStatus?.degradation);
  const isControllerOnly =
    hostRuntimeStatus?.support_level === "controller_only_fallback" ||
    hostRuntimeStatus?.support_level === "unsupported";
  const allowRemoteOn = effectiveAllowRemote ?? hostState.allow_remote;
  const policyBanner = formatAuthPolicyBanner(authPolicy);
  const statusDotClass = !hostRuntimeStatus
    ? "bg-outline"
    : hostRuntimeStatus.support_level === "full_host" && hostRuntimeStatus.engine_running
      ? "bg-tertiary"
      : hostRuntimeStatus.support_level === "view_only_host" || hostRuntimeStatus.allow_remote
        ? "bg-primary"
        : "bg-outline";

  const codecsLabel =
    hostRuntimeStatus?.capabilities.codecs.length
      ? hostRuntimeStatus.capabilities.codecs.map((c) => c.toUpperCase()).join(" / ")
      : "HEVC / H264";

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
      className="lp-dialog p-0 m-auto w-[540px] max-w-[calc(100vw-32px)] max-h-[86vh] rounded-md border border-outline-variant bg-surface text-on-surface shadow-lg overflow-hidden"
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

      <div className="p-5 flex flex-col gap-4 overflow-y-auto max-h-[calc(86vh-116px)]">
        {/* Security Policy Banner */}
        <div className="px-3.5 py-2.5 rounded border border-primary/20 bg-secondary/70 flex items-start gap-2.5">
          <span
            className="material-symbols-outlined text-[18px] text-primary mt-0.5 shrink-0"
            aria-hidden="true"
          >
            shield_lock
          </span>
          <div className="flex flex-col gap-0.5 min-w-0">
            <span className="font-label text-label-sm text-on-secondary">{policyBanner.title}</span>
            <span className="font-body text-body-sm text-on-secondary/80">
              {policyBanner.subtitle}
            </span>
          </div>
        </div>

        {/* Allow Remote Toggle */}
        <div className="flex items-center justify-between gap-3 px-3.5 py-3 rounded border border-outline-variant bg-background/50">
          <div className="flex flex-col gap-0.5 min-w-0">
            <span
              id="settings-allow-remote-label"
              className="font-label text-label-md text-on-surface"
            >
              允许本机被远程
            </span>
            <span
              id="settings-allow-remote-desc"
              className="font-mono text-mono-xs text-on-surface-variant tabular-nums truncate"
            >
              {isControllerOnly
                ? "当前设备仅支持主控模式 · 不支持开启被控"
                : `${hostState.local_ip}:${hostRuntimeStatus?.capabilities.stream_http_port ?? hostState.host_port} · 关闭后立即断开会话并停服`}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={allowRemoteOn}
            aria-labelledby="settings-allow-remote-label"
            aria-describedby="settings-allow-remote-desc"
            aria-busy={togglingAllowRemote}
            disabled={togglingAllowRemote}
            onClick={onToggleAllowRemote}
            className={`relative inline-flex h-5 w-9 shrink-0 rounded-full p-0.5 transition-colors duration-spring-switch ease-spring-switch disabled:opacity-60 ${
              isControllerOnly ? "cursor-not-allowed" : "cursor-pointer"
            } ${allowRemoteOn ? "bg-primary" : "bg-surface-container-high"}`}
          >
            <span
              className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-surface shadow-sm transition-transform duration-spring-switch ease-spring-switch ${
                allowRemoteOn ? "translate-x-4" : "translate-x-0"
              }`}
            />
          </button>
        </div>

        {/* Unified Cross-Platform Host Status Card (Win & macOS) */}
        <div className="px-3.5 py-3 rounded border border-outline-variant bg-background/50 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <span className={`w-2 h-2 rounded-full shrink-0 ${statusDotClass}`} />
              <span className="font-label text-label-md text-on-surface truncate">
                本机被控状态
              </span>
              {hostRuntimeStatus && (
                <span className="px-2 py-0.5 rounded-full bg-surface border border-outline-variant font-label text-label-sm text-on-surface-variant shrink-0">
                  {formatSupportLevel(hostRuntimeStatus)}
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={recheckingHost}
              onClick={() => void handleRecheckHost()}
              className="px-2.5 py-1 rounded border border-outline-variant bg-surface font-label text-label-sm text-on-surface hover:bg-surface-container-low disabled:opacity-50 transition-colors duration-state-change shrink-0"
            >
              {recheckingHost ? "检测中…" : "重新检测"}
            </button>
          </div>

          <p className="font-body text-body-sm text-on-surface-variant">
            {hostRuntimeStatus?.summary || "正在检测本机硬件编码、虚拟显示与系统权限状态…"}
          </p>

          {hostRuntimeStatus && (
            <div className="grid grid-cols-2 gap-2">
              <div className="px-2.5 py-2 rounded bg-surface border border-outline-variant flex flex-col gap-0.5">
                <span className="font-label text-label-sm text-on-surface-variant">虚拟显示</span>
                <span className="font-body text-body-sm text-on-surface">
                  {formatVirtualDisplay(hostRuntimeStatus.capabilities.virtual_display)}
                </span>
              </div>
              <div className="px-2.5 py-2 rounded bg-surface border border-outline-variant flex flex-col gap-0.5">
                <span className="font-label text-label-sm text-on-surface-variant">系统音频</span>
                <span className="font-body text-body-sm text-on-surface">
                  {formatAudioCapture(hostRuntimeStatus.capabilities.audio_capture)}
                </span>
              </div>
              <div className="px-2.5 py-2 rounded bg-surface border border-outline-variant flex flex-col gap-0.5">
                <span className="font-label text-label-sm text-on-surface-variant">硬件编码</span>
                <span className="font-mono text-mono-xs text-on-surface truncate">
                  {hostRuntimeStatus.capabilities.gpu_adapter || codecsLabel}
                </span>
              </div>
              <div className="px-2.5 py-2 rounded bg-surface border border-outline-variant flex flex-col gap-0.5">
                <span className="font-label text-label-sm text-on-surface-variant">串流端口</span>
                <span className="font-mono text-mono-xs text-on-surface tabular-nums">
                  {hostRuntimeStatus.capabilities.stream_http_port} /{" "}
                  {hostRuntimeStatus.capabilities.stream_https_port} · 配对{" "}
                  {hostRuntimeStatus.capabilities.lan_ctrl_port}
                </span>
              </div>
            </div>
          )}

          {/* Gentle Degradation / Permission Remediation Block */}
          {degradationMessage && (
            <div
              className={`px-3 py-2.5 rounded border flex flex-col gap-2 ${
                isControllerOnly
                  ? "border-primary/20 bg-secondary/60 text-on-secondary"
                  : "border-outline-variant bg-surface text-on-surface"
              }`}
            >
              <p className="font-body text-body-sm leading-relaxed">{degradationMessage}</p>
              {permissionActions.length > 0 && (
                <div className="flex flex-wrap gap-2 pt-0.5">
                  {permissionActions.map((kind) => (
                    <button
                      key={kind}
                      type="button"
                      onClick={() => void onOpenPermissionSettings(kind)}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-primary text-on-primary font-label text-label-sm hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
                    >
                      <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                        open_in_new
                      </span>
                      <span>{PERMISSION_LABELS[kind]}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {hostRuntimeStatus && hostRuntimeStatus.active_sessions > 0 && (
            <div className="flex items-center justify-between gap-2 pt-1 border-t border-outline-variant">
              <span className="font-body text-body-sm text-tertiary">
                当前有 {hostRuntimeStatus.active_sessions} 个活跃远端连接
              </span>
              <button
                type="button"
                onClick={() => void onDisconnectHostSession(null)}
                className="px-2.5 py-1 rounded bg-error-container text-error font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change"
              >
                断开当前远程
              </button>
            </div>
          )}
        </div>

        {/* Collapsible Trusted Clients Permission Management */}
        <div className="rounded border border-outline-variant bg-background/50 overflow-hidden">
          <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
            <button
              type="button"
              aria-expanded={trustSectionOpen}
              aria-controls="settings-trusted-devices-panel"
              onClick={() => setTrustSectionOpen((prev) => !prev)}
              className="flex-1 flex items-center gap-2 text-left text-on-surface hover:text-primary transition-colors duration-state-change"
            >
              <span
                className="material-symbols-outlined text-[16px] text-on-surface-variant transition-transform duration-state-change"
                style={{ transform: trustSectionOpen ? "rotate(0deg)" : "rotate(-90deg)" }}
                aria-hidden="true"
              >
                expand_more
              </span>
              <span className="font-label text-label-md">已信任设备权限管理</span>
              <span className="px-1.5 py-0.5 rounded-full bg-surface border border-outline-variant font-mono text-mono-xs text-on-surface-variant tabular-nums">
                {trustedClients.length + trustedHosts.length}
              </span>
            </button>
            <button
              type="button"
              disabled={refreshingClients}
              onClick={() => void handleRefreshClients()}
              className="px-2 py-1 rounded border border-outline-variant bg-surface font-label text-label-sm text-on-surface-variant hover:text-on-surface hover:bg-surface-container-low disabled:opacity-50 transition-colors duration-state-change"
            >
              {refreshingClients ? "刷新中…" : "刷新"}
            </button>
          </div>

          <AnimatePresence initial={false}>
            {trustSectionOpen && (
              <motion.div
                id="settings-trusted-devices-panel"
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2, ease: [0.32, 0.72, 0, 1] }}
                className="overflow-hidden border-t border-outline-variant bg-surface"
              >
                <div className="p-3 flex flex-col gap-3">
                  {/* Paired Controllers Allowed to Access This Host */}
                  <div className="flex flex-col gap-1.5">
                    <span className="font-label text-label-sm text-on-surface-variant">
                      允许控制本机的设备（{trustedClients.length}）
                    </span>
                    {trustedClients.length > 0 ? (
                      <ul className="flex flex-col divide-y divide-outline-variant border border-outline-variant rounded overflow-hidden">
                        {trustedClients.map((client) => {
                          const preset = classifyPermissionPreset(client.permission);
                          const busy = busyClientId === client.uuid;
                          const fp = shortSpki(client.spki_sha256);
                          return (
                            <li
                              key={client.uuid}
                              className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 bg-surface"
                            >
                              <div className="flex flex-col min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <span className="font-label text-label-md text-on-surface truncate">
                                    {client.name}
                                  </span>
                                  {client.connected && (
                                    <span className="px-1.5 py-0.5 rounded-full bg-tertiary-container text-tertiary font-label text-[11px]">
                                      已连接
                                    </span>
                                  )}
                                </div>
                                {fp && (
                                  <span className="font-mono text-mono-xs text-on-surface-variant">
                                    指纹 {fp}
                                  </span>
                                )}
                              </div>

                              <div className="flex items-center gap-1 shrink-0">
                                <button
                                  type="button"
                                  disabled={busy}
                                  aria-pressed={preset === "full_control"}
                                  aria-label={`将 ${client.name} 设为完整控制`}
                                  onClick={() => void handleClientPreset(client, "full")}
                                  className={`px-2 py-1 rounded font-label text-label-sm transition-colors duration-state-change disabled:opacity-50 ${
                                    preset === "full_control"
                                      ? "bg-primary text-on-primary"
                                      : "border border-outline-variant bg-background/60 text-on-surface-variant hover:text-on-surface"
                                  }`}
                                >
                                  完整控制
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  aria-pressed={preset === "view_only"}
                                  aria-label={`将 ${client.name} 设为仅观看`}
                                  onClick={() => void handleClientPreset(client, "view")}
                                  className={`px-2 py-1 rounded font-label text-label-sm transition-colors duration-state-change disabled:opacity-50 ${
                                    preset === "view_only"
                                      ? "bg-primary text-on-primary"
                                      : "border border-outline-variant bg-background/60 text-on-surface-variant hover:text-on-surface"
                                  }`}
                                >
                                  仅观看
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  aria-label={`解除对 ${client.name} 的信任`}
                                  onClick={() => void handleRevoke(client.uuid)}
                                  className="px-2 py-1 rounded font-label text-label-sm text-error hover:bg-error-container/70 disabled:opacity-50 transition-colors duration-state-change"
                                >
                                  解除信任
                                </button>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      <p className="px-3 py-2 rounded border border-dashed border-outline-variant font-body text-body-sm text-on-surface-variant">
                        暂无已配对控制端设备。完成首次局域网扫码或核验码配对后将自动出现在此处。
                      </p>
                    )}
                  </div>

                  {/* Locally Trusted Target Hosts (Controller side) */}
                  {trustedHosts.length > 0 && (
                    <div className="flex flex-col gap-1.5">
                      <span className="font-label text-label-sm text-on-surface-variant">
                        本机已信任的远端主机（{trustedHosts.length}）
                      </span>
                      <ul className="flex flex-col divide-y divide-outline-variant border border-outline-variant rounded overflow-hidden">
                        {trustedHosts.map((host) => (
                          <li
                            key={host.device_id}
                            className="px-3 py-2 flex items-center justify-between gap-2 bg-surface"
                          >
                            <div className="flex flex-col min-w-0">
                              <span className="font-label text-label-sm text-on-surface truncate">
                                {host.name}
                              </span>
                              <span className="font-mono text-mono-xs text-on-surface-variant truncate">
                                {host.last_known_addr ?? "局域网已固定"} ·{" "}
                                {shortSpki(host.spki_sha256) ?? "SPKI 已固定"}
                              </span>
                            </div>
                            <button
                              type="button"
                              aria-label={`移除已信任主机 ${host.name}`}
                              onClick={() => void onRemoveTrustedHost(host.device_id)}
                              className="px-2 py-1 rounded font-label text-label-sm text-error hover:bg-error-container/70 transition-colors duration-state-change shrink-0"
                            >
                              移除信任
                            </button>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Optional Control Server URL */}
        <div className="px-3.5 py-3 rounded border border-outline-variant bg-background/50 flex flex-col gap-2">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="settings-server-url" className="font-label text-label-sm text-on-surface">
              控制服务器（可选 · 跨网账号同步）
            </label>
            <span className="font-body text-[11px] text-on-surface-variant">纯局域网无需配置</span>
          </div>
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

        {/* Technical Overview (Zero third-party branding exposed) */}
        <div className="divide-y divide-outline-variant border border-outline-variant rounded overflow-hidden">
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">串流渲染窗口</span>
            <span className="font-mono text-mono-sm text-on-surface">
              纯原生 GPU（Metal / D3D11）
            </span>
          </div>
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">本机被控内核</span>
            <span className="font-body text-body-sm text-on-surface">
              瞬连内置内核（SudoVDA / ScreenCaptureKit）
            </span>
          </div>
          <div className="px-3.5 py-2.5 flex items-center justify-between bg-surface">
            <span className="font-body text-body-sm text-on-surface-variant">发现与传输</span>
            <span className="font-body text-body-sm text-on-surface">
              局域网自动发现直连（预留同账号与 P2P）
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
