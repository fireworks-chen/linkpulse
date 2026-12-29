import { useEffect, useId, useRef, useState } from "react";
import { CheckCircle2, FolderCog, Hand, RefreshCw, RotateCcw } from "lucide-react";
import type { MacPermissionStatus, PermissionKind } from "../types";
import { Mark } from "../ui/OsIcon";

/**
 * Resolves the exact macOS System Settings label for the Accessibility / remote input permission:
 * - macOS 27.3+: "系统与 App 保护覆盖"
 * - macOS 27.0–27.2: "设备控制和数据访问"
 * - macOS < 27: "辅助功能"
 */
export function getMacAccessibilityPermissionTitle(osMajor: number, osMinor: number): string {
  if (osMajor > 27 || (osMajor === 27 && osMinor >= 3)) {
    return "系统与 App 保护覆盖";
  }
  if (osMajor === 27) {
    return "设备控制和数据访问";
  }
  return "辅助功能";
}

/** Returns true only on macOS when either required TCC permission is missing. */
export function hasMissingMacPermissions(status: MacPermissionStatus | null | undefined): boolean {
  if (!status?.is_macos) return false;
  return !status.accessibility_granted || !status.screen_recording_granted;
}

/** Returns true on macOS once both required TCC permissions are granted (P0 full control). */
export function canConfirmMacControlled(status: MacPermissionStatus | null | undefined): boolean {
  if (!status?.is_macos) return false;
  return Boolean(status.accessibility_granted && status.screen_recording_granted);
}

/**
 * Returns true on macOS in P1 state (Screen Recording granted, Accessibility still missing):
 * matches `crates/linkpulse-host-mac/src/permissions.rs` P1 View-Only host tier which starts in
 * view-only mode and hot-upgrades seamlessly to P0 full control once Accessibility is granted.
 */
export function canEnableMacViewOnly(status: MacPermissionStatus | null | undefined): boolean {
  if (!status?.is_macos) return false;
  return Boolean(status.screen_recording_granted && !status.accessibility_granted);
}

export interface MacPermissionModalProps {
  open: boolean;
  status: MacPermissionStatus | null;
  autoRequestOnOpen?: boolean;
  enableAllowRemoteOnConfirm?: boolean;
  onClose: () => void;
  onAutoRequestMissing: () => Promise<MacPermissionStatus | null>;
  onRequestPermission: (kind: PermissionKind) => Promise<MacPermissionStatus | null>;
  onRefreshStatus: () => Promise<MacPermissionStatus | null>;
  onConfirmAllowRemote: () => Promise<void>;
  onRelaunchApp: () => Promise<void>;
}

/**
 * Clean vector miniature of macOS System Settings -> 隐私与安全 -> 瞬连 LinkPulse switch,
 * adapting its highlighted heading dynamically to whichever permission is currently focused/missing.
 */
function MacPrivacyGuideIllustration({
  highlightLabel,
  highlightTone,
}: {
  highlightLabel: string;
  highlightTone: "blue" | "red";
}) {
  return (
    <div className="lp-mac-perm-visual" aria-hidden="true">
      <div className="lp-mac-perm-window">
        <div className="lp-mac-perm-window-bar">
          <span className="lp-mac-perm-dot bg-[#ff5f57]" />
          <span className="lp-mac-perm-dot bg-[#febc2e]" />
          <span className="lp-mac-perm-dot bg-[#28c840]" />
        </div>
        <div className="lp-mac-perm-window-body">
          <div className="lp-mac-perm-window-side">
            <div className="h-2.5 w-12 rounded bg-[#e5e7eb] mb-2" />
            <div className="space-y-1.5">
              <div className="h-2 w-10 rounded bg-[#edf0f4]" />
              <div className="h-2 w-11 rounded bg-[#edf0f4]" />
              <div className="h-2 w-9 rounded bg-[#edf0f4]" />
              <div className="h-2 w-12 rounded bg-[#266eff]/25" />
              <div className="h-2 w-10 rounded bg-[#edf0f4]" />
              <div className="h-2 w-8 rounded bg-[#edf0f4]" />
            </div>
          </div>
          <div className="lp-mac-perm-window-pane">
            <div className="h-2.5 w-20 rounded bg-[#e5e7eb] mb-2.5" />
            <div className="space-y-2">
              <div className="h-4 rounded bg-[#f3f5f8]" />
              <div className="h-4 rounded bg-[#f3f5f8]" />
              <div className="h-4 rounded bg-[#f3f5f8]" />
              <div className="h-4 rounded bg-[#f3f5f8]" />
            </div>
          </div>
        </div>
      </div>

      {/* Top floating target pane badge */}
      <div className="lp-mac-perm-callout-top">
        <span
          className={`inline-block w-2 h-2 rounded-full shrink-0 ${
            highlightTone === "red" ? "bg-[#f0483e]" : "bg-[#266eff]"
          }`}
        />
        <span className="truncate">{highlightLabel}</span>
      </div>

      {/* Middle floating toggle card showing 瞬连 LinkPulse turned ON */}
      <div className="lp-mac-perm-callout-toggle">
        <div className="flex items-center gap-2 min-w-0">
          <Mark size={18} />
          <span className="text-[12px] font-semibold text-[#1f2329] truncate">瞬连 LinkPulse</span>
        </div>
        <span className="lp-mac-perm-mini-switch">
          <span className="lp-mac-perm-mini-knob" />
        </span>
      </div>

      {/* Bottom-left floating 隐私与安全 badge */}
      <div className="lp-mac-perm-callout-privacy">
        <Hand size={12} />
        <span>隐私与安全</span>
      </div>
    </div>
  );
}

export function MacPermissionModal({
  open,
  status,
  autoRequestOnOpen = true,
  enableAllowRemoteOnConfirm = true,
  onClose,
  onAutoRequestMissing,
  onRequestPermission,
  onRefreshStatus,
  onConfirmAllowRemote,
  onRelaunchApp,
}: MacPermissionModalProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const autoRequestedForCycleRef = useRef(false);
  const [busyKind, setBusyKind] = useState<
    PermissionKind | "confirm" | "view_only" | "relaunch" | "refresh" | null
  >(null);
  const [hoveredKind, setHoveredKind] = useState<"accessibility" | "screen_recording" | null>(null);
  const [showAxGuide, setShowAxGuide] = useState(false);

  const isServer = typeof window === "undefined";
  const effectiveStatus = status?.is_macos ? status : null;
  const hasMacStatus = Boolean(effectiveStatus);
  const missingRequiredPerms = hasMissingMacPermissions(effectiveStatus);

  // Sync native <dialog> top-layer modal state via showModal() / close().
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && hasMacStatus) {
      if (!dialog.open && typeof dialog.showModal === "function") {
        dialog.showModal();
        panelRef.current?.focus({ preventScroll: true });
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open, hasMacStatus]);

  // Reset per-open auto-request guard when modal closes; auto-request missing TCC permissions
  // once when opened so macOS automatically registers LinkPulse in System Settings.
  useEffect(() => {
    if (!open || !hasMacStatus) {
      autoRequestedForCycleRef.current = false;
      setShowAxGuide(false);
      return;
    }
    if (autoRequestOnOpen && !autoRequestedForCycleRef.current && missingRequiredPerms) {
      autoRequestedForCycleRef.current = true;
      void onAutoRequestMissing();
    }
  }, [open, hasMacStatus, missingRequiredPerms, autoRequestOnOpen, onAutoRequestMissing]);

  // Poll live macOS TCC status every 1.5s + immediately on window focus while the modal is open.
  // Depends strictly on boolean `hasMacStatus` (never the `effectiveStatus` object reference)
  // so every 1.5s status update does not tear down and recreate the interval or focus listener.
  useEffect(() => {
    if (!open || !hasMacStatus) return;

    let cancelled = false;
    let inFlight = false;

    const refresh = () => {
      if (cancelled || inFlight) return;
      inFlight = true;
      void onRefreshStatus().finally(() => {
        inFlight = false;
      });
    };

    const timer = window.setInterval(refresh, 1500);
    window.addEventListener("focus", refresh);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [open, hasMacStatus, onRefreshStatus]);

  if (!effectiveStatus) {
    return null;
  }

  const accessibilityTitle = getMacAccessibilityPermissionTitle(
    effectiveStatus.os_major,
    effectiveStatus.os_minor
  );
  const isMacOs273Plus =
    effectiveStatus.os_major > 27 ||
    (effectiveStatus.os_major === 27 && effectiveStatus.os_minor >= 3);
  const accessibilityGranted = effectiveStatus.accessibility_granted;
  const screenRecordingGranted = effectiveStatus.screen_recording_granted;
  const allGranted = canConfirmMacControlled(effectiveStatus);
  const canEnableViewOnly = enableAllowRemoteOnConfirm && canEnableMacViewOnly(effectiveStatus);
  const showRestartButton =
    effectiveStatus.screen_recording_may_need_restart && !screenRecordingGranted;

  const activeHighlightKind: "accessibility" | "screen_recording" =
    hoveredKind ?? (!screenRecordingGranted ? "screen_recording" : "accessibility");
  const highlightLabel =
    activeHighlightKind === "screen_recording" ? "录屏与系统录音" : accessibilityTitle;
  const highlightTone = activeHighlightKind === "screen_recording" ? "red" : "blue";

  const handleRequestSingle = async (kind: PermissionKind) => {
    if (busyKind) return;
    setBusyKind(kind);
    try {
      await onRequestPermission(kind);
    } finally {
      setBusyKind(null);
    }
  };

  const handleManualRefresh = async () => {
    if (busyKind) return;
    setBusyKind("refresh");
    try {
      await onRefreshStatus();
    } finally {
      setBusyKind(null);
    }
  };

  const handleConfirm = async () => {
    if (!allGranted || busyKind) return;
    if (!enableAllowRemoteOnConfirm) {
      onClose();
      return;
    }
    setBusyKind("confirm");
    try {
      await onConfirmAllowRemote();
      onClose();
    } finally {
      setBusyKind(null);
    }
  };

  const handleEnableViewOnly = async () => {
    if (!canEnableViewOnly || busyKind) return;
    setBusyKind("view_only");
    try {
      await onConfirmAllowRemote();
      onClose();
    } finally {
      setBusyKind(null);
    }
  };

  const handleRelaunch = async () => {
    if (busyKind) return;
    setBusyKind("relaunch");
    try {
      await onRelaunchApp();
    } finally {
      setBusyKind(null);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      open={isServer ? open : undefined}
      aria-labelledby={titleId}
      data-testid="mac-permission-modal"
      className="lp-mac-perm-dialog"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClose={() => {
        if (dialogRef.current) {
          dialogRef.current.returnValue = "";
        }
        if (open) onClose();
      }}
    >
      <div ref={panelRef} tabIndex={-1} className="lp-mac-perm-panel focus:outline-none">
        <div className="px-7 pt-6 pb-5">
          <h1 id={titleId} className="text-[20px] font-bold text-[#1f2329] tracking-tight m-0">
            系统权限配置
          </h1>
          <p className="text-[13px] text-[#555c68] mt-2 mb-0 leading-relaxed">
            请前往系统设置-“隐私与安全”开启以下权限，以使用瞬连 LinkPulse 完整功能。
          </p>

          <div className="mt-5 grid grid-cols-[224px_1fr] gap-5 items-stretch">
            <MacPrivacyGuideIllustration
              highlightLabel={highlightLabel}
              highlightTone={highlightTone}
            />

            <div className="rounded-[12px] bg-[#f7f8fa] border border-[#eef0f4] divide-y divide-[#eaedf2] flex flex-col justify-center">
              {/* Row 1: Accessibility / macOS 27.3 系统与 App 保护覆盖 */}
              <div
                className="px-4 py-4 flex items-center justify-between gap-3"
                onMouseEnter={() => setHoveredKind("accessibility")}
                onMouseLeave={() => setHoveredKind(null)}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className="w-9 h-9 rounded-[9px] bg-[#266eff] text-white inline-flex items-center justify-center shrink-0 mt-0.5 shadow-sm"
                    aria-hidden="true"
                  >
                    <FolderCog size={18} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-[14.5px] font-semibold text-[#1f2329] leading-snug">
                      {accessibilityTitle}
                    </div>
                    <div className="text-[12px] text-[#555c68] mt-1 leading-relaxed">
                      授权后，在远程时方可支持使用键鼠控制本设备。
                      {isMacOs273Plus && !accessibilityGranted && (
                        <button
                          type="button"
                          data-testid="mac-perm-ax-guide-toggle"
                          aria-expanded={showAxGuide}
                          onClick={() => setShowAxGuide((prev) => !prev)}
                          className="ml-1 inline text-[12px] font-medium text-[#266eff] hover:underline bg-transparent border-0 p-0"
                        >
                          {showAxGuide ? "收起教程" : "查看教程"}
                        </button>
                      )}
                    </div>
                  </div>
                </div>
                <div className="shrink-0">
                  {accessibilityGranted ? (
                    <span
                      data-testid="mac-perm-ax-granted"
                      className="inline-flex items-center gap-1 text-[13px] font-medium text-[#1f2329]"
                    >
                      <CheckCircle2 size={16} className="text-[#266eff]" />
                      <span>已授权</span>
                    </span>
                  ) : (
                    <button
                      type="button"
                      data-testid="mac-perm-ax-open"
                      disabled={busyKind !== null}
                      onClick={() => void handleRequestSingle("accessibility")}
                      className="h-8 px-3.5 rounded-[7px] bg-[#e9ecf2] hover:bg-[#dfe4ed] text-[13px] font-medium text-[#1f2329] transition-colors"
                    >
                      {busyKind === "accessibility" ? "正在打开…" : "去开启"}
                    </button>
                  )}
                </div>
              </div>

              {/* Row 2: Screen Recording & System Audio */}
              <div
                className="px-4 py-4 flex items-center justify-between gap-3"
                onMouseEnter={() => setHoveredKind("screen_recording")}
                onMouseLeave={() => setHoveredKind(null)}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className="w-9 h-9 rounded-[9px] bg-[#f0483e] text-white inline-flex items-center justify-center shrink-0 mt-0.5 shadow-sm"
                    aria-hidden="true"
                  >
                    <span className="w-5 h-5 rounded-full border-2 border-white inline-flex items-center justify-center">
                      <span className="w-2 h-2 rounded-full bg-white" />
                    </span>
                  </span>
                  <div className="min-w-0">
                    <div className="text-[14.5px] font-semibold text-[#1f2329] leading-snug">
                      录屏与系统录音
                    </div>
                    <div className="text-[12px] text-[#555c68] mt-1 leading-relaxed">
                      授权后重启瞬连 LinkPulse，在远程时方可支持观看本设备屏幕。
                    </div>
                  </div>
                </div>
                <div className="shrink-0">
                  {screenRecordingGranted ? (
                    <span
                      data-testid="mac-perm-sc-granted"
                      className="inline-flex items-center gap-1 text-[13px] font-medium text-[#1f2329]"
                    >
                      <CheckCircle2 size={16} className="text-[#266eff]" />
                      <span>已授权</span>
                    </span>
                  ) : (
                    <button
                      type="button"
                      data-testid="mac-perm-sc-open"
                      disabled={busyKind !== null}
                      onClick={() => void handleRequestSingle("screen_recording")}
                      className="h-8 px-3.5 rounded-[7px] bg-[#e9ecf2] hover:bg-[#dfe4ed] text-[13px] font-medium text-[#1f2329] transition-colors"
                    >
                      {busyKind === "screen_recording" ? "正在打开…" : "去开启"}
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>

          {isMacOs273Plus && !accessibilityGranted && showAxGuide && (
            <div
              data-testid="mac-perm-ax-guide-box"
              className="mt-3.5 px-3.5 py-2.5 rounded-[8px] bg-[#f7f8fa] border border-[#e5e8ef] text-[12px] text-[#3b424d] leading-relaxed"
            >
              <div className="font-semibold text-[#1f2329] mb-1">
                macOS 27.3+「系统与 App 保护覆盖」开启步骤：
              </div>
              <ol className="m-0 pl-4 space-y-0.5">
                <li>点击上方「去开启」，前往「系统设置 → 隐私与安全 → 系统与 App 保护覆盖」；</li>
                <li>
                  点击列表左下角 <strong>「+」</strong>，选择 <strong>瞬连 LinkPulse.app</strong>{" "}
                  并允许控制整台 Mac 和所有 App；
                </li>
                <li>返回本窗口后会自动检测并切换为「已授权」。</li>
              </ol>
            </div>
          )}

          {showRestartButton && (
            <div
              role="status"
              className="mt-3.5 px-3.5 py-2 rounded-[8px] bg-[#eef5ff] border border-[#d6e6ff] text-[12px] text-[#1d4ed8] flex items-center justify-between gap-3"
            >
              <span>
                已在系统设置中开启「录屏与系统录音」？点击「重启生效」即可让新权限生效。若重编开发版后已勾选仍未识别，请先在系统设置中选中本应用点「-」移除再重新添加。
              </span>
            </div>
          )}

          {!effectiveStatus.running_in_app_bundle && (
            <div
              role="status"
              className="mt-3 px-3.5 py-2 rounded-[8px] bg-[#fff7ed] border border-[#fed7aa] text-[12px] text-[#9a3412]"
            >
              当前以开发裸进程运行，macOS 隐私授权可能归属到启动终端；正式使用请打开已打包的「瞬连 LinkPulse.app」。
            </div>
          )}
        </div>

        <div className="px-7 py-3.5 border-t border-[#eef0f4] bg-[#fcfcfd] flex items-center justify-between gap-3">
          <button
            type="button"
            disabled={busyKind !== null}
            onClick={() => void handleManualRefresh()}
            className="inline-flex items-center gap-1.5 text-[12.5px] text-[#555c68] hover:text-[#1f2329] bg-transparent border-0 p-1 rounded"
          >
            <RefreshCw size={13} className={busyKind === "refresh" ? "animate-spin" : ""} />
            <span>重新检测</span>
          </button>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              autoFocus={!allGranted}
              onClick={onClose}
              className="h-8 px-5 rounded-[7px] bg-[#eef0f4] hover:bg-[#e3e7ee] text-[13px] font-medium text-[#1f2329] border-0 transition-colors"
            >
              取消
            </button>
            {showRestartButton && (
              <button
                type="button"
                data-testid="mac-perm-relaunch"
                disabled={busyKind !== null}
                onClick={() => void handleRelaunch()}
                className="h-8 px-4 rounded-[7px] bg-[#266eff] hover:bg-[#1a5be6] text-[13px] font-medium text-white border-0 inline-flex items-center gap-1.5 transition-colors"
              >
                <RotateCcw size={13} />
                <span>{busyKind === "relaunch" ? "重启中…" : "重启生效"}</span>
              </button>
            )}
            {canEnableViewOnly && (
              <button
                type="button"
                data-testid="mac-perm-view-only"
                disabled={busyKind !== null}
                onClick={() => void handleEnableViewOnly()}
                className="h-8 px-4 rounded-[7px] bg-[#e8f2ff] hover:bg-[#d8e8ff] text-[13px] font-medium text-[#266eff] border-0 transition-colors"
              >
                {busyKind === "view_only" ? "开启中…" : "仅观看模式开启"}
              </button>
            )}
            <button
              type="button"
              data-testid="mac-perm-confirm"
              autoFocus={allGranted}
              disabled={!allGranted || busyKind !== null}
              onClick={() => void handleConfirm()}
              className={`h-8 px-5 rounded-[7px] text-[13px] font-medium border-0 transition-colors ${
                allGranted
                  ? "bg-[#266eff] hover:bg-[#1a5be6] text-white"
                  : "bg-[#f0f2f6] text-[#a7aeb8] !opacity-100 cursor-default"
              }`}
            >
              {enableAllowRemoteOnConfirm
                ? busyKind === "confirm"
                  ? "开启中…"
                  : "允许被控"
                : "完成"}
            </button>
          </div>
        </div>
      </div>
    </dialog>
  );
}
