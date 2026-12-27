import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import { encode as encodeQr } from "uqr";
import { copyTextToClipboard } from "../lib/streamNegotiation";
import { createLanPairCode, redeemLanPairCode } from "../lib/tauriBridge";
import type {
  HostRuntimeStatus,
  LanTrustCodeTicket,
  LocalHostState,
  PermissionPreset,
  TrustedHostRecord,
} from "../types";

interface LanPairAddDialogProps {
  open: boolean;
  hostState: LocalHostState;
  hostRuntimeStatus?: HostRuntimeStatus | null;
  effectiveAllowRemote?: boolean;
  togglingAllowRemote?: boolean;
  initialTab?: "share" | "redeem";
  initialTargetAddr?: string;
  onToggleAllowRemote: () => void;
  onPairedHost: (record: TrustedHostRecord) => Promise<void> | void;
  onClose: () => void;
}

function buildQrSvgPath(payload: string): { size: number; path: string } {
  const qr = encodeQr(payload, { ecc: "M", border: 1 });
  const parts: string[] = [];
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.data[y]?.[x]) {
        parts.push(`M${x},${y}h1v1h-1z`);
      }
    }
  }
  return { size: qr.size, path: parts.join("") };
}

function formatSixDigitCode(code: string): string {
  const digits = code.replace(/\D/g, "");
  if (digits.length === 6) {
    return `${digits.slice(0, 3)}-${digits.slice(3)}`;
  }
  return code;
}

function isGateBlocked(status: HostRuntimeStatus | null | undefined): boolean {
  if (!status) return false;
  return (
    status.support_level === "unsupported" ||
    status.support_level === "controller_only_fallback" ||
    status.degradation === "unsupported_hardware_or_os"
  );
}

export function LanPairAddDialog({
  open,
  hostState,
  hostRuntimeStatus,
  effectiveAllowRemote,
  togglingAllowRemote = false,
  initialTab = "share",
  initialTargetAddr,
  onToggleAllowRemote,
  onPairedHost,
  onClose,
}: LanPairAddDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const shareTabRef = useRef<HTMLButtonElement>(null);
  const redeemTabRef = useRef<HTMLButtonElement>(null);
  const ticketReqSeqRef = useRef(0);
  const copyTimerRef = useRef<number | null>(null);
  const lastCopyMsgRef = useRef("");
  const wasOpenRef = useRef(false);
  const idPrefix = useId();

  const [tab, setTab] = useState<"share" | "redeem">("share");
  const [preset, setPreset] = useState<PermissionPreset>("full_control");
  const [ticket, setTicket] = useState<LanTrustCodeTicket | null>(null);
  const [loadingTicket, setLoadingTicket] = useState(false);
  const [remainingSecs, setRemainingSecs] = useState<number>(0);

  const [targetAddr, setTargetAddr] = useState("");
  const [codeInput, setCodeInput] = useState("");
  const [redeeming, setRedeeming] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [feedbackTone, setFeedbackTone] = useState<"info" | "error">("info");
  const [copiedKind, setCopiedKind] = useState<"code" | "uri" | "failed" | null>(null);
  const [copyStatusText, setCopyStatusText] = useState("");

  const gateBlocked = isGateBlocked(hostRuntimeStatus);
  const allowRemoteEffective = effectiveAllowRemote ?? hostState.allow_remote;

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

  useEffect(() => {
    return () => {
      ticketReqSeqRef.current += 1;
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!justOpened) return;

    setFeedback("");
    setCopiedKind(null);
    setCopyStatusText("");
    if (initialTargetAddr) {
      setTargetAddr(initialTargetAddr);
      setTab("redeem");
    } else {
      setTargetAddr("");
      setTab(gateBlocked ? "redeem" : initialTab);
    }
  }, [open, initialTargetAddr, initialTab, gateBlocked]);

  const generateTicket = useCallback(
    async (selectedPreset: PermissionPreset) => {
      if (!allowRemoteEffective || gateBlocked) {
        setTicket(null);
        return;
      }
      const seq = ++ticketReqSeqRef.current;
      setLoadingTicket(true);
      setFeedback("");
      try {
        const created = await createLanPairCode(selectedPreset);
        if (seq !== ticketReqSeqRef.current) return;
        setTicket(created);
      } catch (err) {
        if (seq !== ticketReqSeqRef.current) return;
        setTicket(null);
        setFeedbackTone("error");
        setFeedback(err instanceof Error ? err.message : "生成局域网配对码失败");
      } finally {
        if (seq === ticketReqSeqRef.current) {
          setLoadingTicket(false);
        }
      }
    },
    [allowRemoteEffective, gateBlocked]
  );

  useEffect(() => {
    if (!open || tab !== "share") return;
    void generateTicket(preset);
  }, [open, tab, preset, generateTicket]);

  useEffect(() => {
    if (!open || !ticket) {
      setRemainingSecs(0);
      return;
    }
    const updateCountdown = () => {
      const diff = Math.max(0, Math.floor((Date.parse(ticket.expires_at) - Date.now()) / 1000));
      setRemainingSecs(diff);
    };
    updateCountdown();
    const timer = window.setInterval(updateCountdown, 1000);
    return () => window.clearInterval(timer);
  }, [open, ticket]);

  const qrSvg = useMemo(() => {
    if (!ticket) return null;
    return buildQrSvgPath(ticket.qr_uri);
  }, [ticket]);

  const announceCopy = (kind: "code" | "uri", ok: boolean, detail: string) => {
    if (copyTimerRef.current) {
      window.clearTimeout(copyTimerRef.current);
    }
    setCopiedKind(ok ? kind : "failed");
    let message = ok ? detail : "复制失败，请手动选中复制";
    if (message === lastCopyMsgRef.current) {
      message += "\u00A0";
    }
    lastCopyMsgRef.current = message;
    setCopyStatusText(message);
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedKind(null);
      setCopyStatusText("");
    }, 2200);
  };

  const handleCopyCode = async () => {
    if (!ticket) return;
    const ok = await copyTextToClipboard(ticket.code);
    announceCopy("code", ok, `已复制 6 位信任码：${formatSixDigitCode(ticket.code)}`);
  };

  const handleCopyQrUri = async () => {
    if (!ticket) return;
    const ok = await copyTextToClipboard(ticket.qr_uri);
    announceCopy("uri", ok, "已复制完整局域网配对链接");
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
      event.preventDefault();
      const next = tab === "share" ? "redeem" : "share";
      setTab(next);
      setFeedback("");
      (next === "share" ? shareTabRef : redeemTabRef).current?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      setTab("share");
      setFeedback("");
      shareTabRef.current?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      setTab("redeem");
      setFeedback("");
      redeemTabRef.current?.focus();
    }
  };

  const handleRedeem = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedCode = codeInput.trim();
    if (!trimmedCode) {
      setFeedbackTone("error");
      setFeedback("请输入 6 位数字信任码，或粘贴二维码链接");
      return;
    }
    setRedeeming(true);
    setFeedback("");
    try {
      const record = await redeemLanPairCode(trimmedCode, targetAddr);
      await onPairedHost(record);
      setCodeInput("");
      setTargetAddr("");
      dialogRef.current?.close();
    } catch (err) {
      setFeedbackTone("error");
      setFeedback(err instanceof Error ? err.message : "信任码配对失败");
    } finally {
      setRedeeming(false);
    }
  };

  const shareTabId = `${idPrefix}-tab-share`;
  const redeemTabId = `${idPrefix}-tab-redeem`;
  const sharePanelId = `${idPrefix}-panel-share`;
  const redeemPanelId = `${idPrefix}-panel-redeem`;
  const feedbackId = `${idPrefix}-feedback`;

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: "any" } as Record<string, string>)}
      aria-labelledby="lan-pair-add-title"
      onClose={() => {
        if (dialogRef.current) {
          dialogRef.current.returnValue = "";
        }
        onClose();
      }}
      className="lp-dialog p-0 m-auto w-[468px] max-w-[calc(100vw-32px)] rounded-md border border-outline-variant bg-surface text-on-surface shadow-lg overflow-hidden"
    >
      <div className="px-5 py-3.5 border-b border-outline-variant bg-background flex items-center justify-between">
        <div className="flex flex-col">
          <h1 id="lan-pair-add-title" className="font-headline text-headline-md text-on-surface">
            添加设备与信任码
          </h1>
          <span className="font-body text-body-sm text-on-surface-variant">
            适用于跨子网或 mDNS 不可用场景 · 证书指纹固定直连
          </span>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="关闭添加设备弹窗"
          className="inline-flex items-center justify-center min-w-[28px] min-h-[28px] rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-state-change"
        >
          <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
            close
          </span>
        </button>
      </div>

      <div className="p-5 flex flex-col gap-4">
        {/* Segmented Control */}
        <div
          className="relative grid grid-cols-2 p-0.5 rounded bg-surface-container-low border border-outline-variant"
          role="tablist"
          aria-label="配对方式"
          onKeyDown={handleTabKeyDown}
        >
          <div
            className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[calc(50%-2px)] rounded-sm bg-surface shadow-sm"
            style={{ transform: tab === "share" ? "translateX(0%)" : "translateX(100%)" }}
            aria-hidden="true"
          />
          <button
            ref={shareTabRef}
            id={shareTabId}
            type="button"
            role="tab"
            aria-selected={tab === "share"}
            aria-controls={sharePanelId}
            tabIndex={tab === "share" ? 0 : -1}
            onClick={() => {
              setTab("share");
              setFeedback("");
            }}
            className={`relative z-10 py-1.5 text-center font-label text-label-md transition-colors duration-state-change ${
              tab === "share" ? "text-on-surface" : "text-on-surface-variant"
            }`}
          >
            本机配对码
          </button>
          <button
            ref={redeemTabRef}
            id={redeemTabId}
            type="button"
            role="tab"
            aria-selected={tab === "redeem"}
            aria-controls={redeemPanelId}
            tabIndex={tab === "redeem" ? 0 : -1}
            onClick={() => {
              setTab("redeem");
              setFeedback("");
            }}
            className={`relative z-10 py-1.5 text-center font-label text-label-md transition-colors duration-state-change ${
              tab === "redeem" ? "text-on-surface" : "text-on-surface-variant"
            }`}
          >
            输入信任码添加
          </button>
        </div>

        {/* Share Host QR & 6-digit Code Tab */}
        <div
          id={sharePanelId}
          role="tabpanel"
          aria-labelledby={shareTabId}
          hidden={tab !== "share"}
          className="flex flex-col gap-4"
        >
          {gateBlocked ? (
            <div className="p-4 rounded border border-primary/20 bg-secondary/60 flex flex-col items-center gap-3 text-center">
              <span
                className="material-symbols-outlined text-[30px] text-primary"
                aria-hidden="true"
              >
                laptop_mac
              </span>
              <p className="font-body text-body-sm text-on-secondary leading-relaxed">
                {hostRuntimeStatus?.summary ||
                  "本机当前处于「仅主控模式」，暂不支持作为被控端生成信任码。你可以直接输入其他主机的 IP 与 6 位信任码完成添加。"}
              </p>
              <button
                type="button"
                onClick={() => {
                  setTab("redeem");
                  setFeedback("");
                }}
                className="px-4 py-1.5 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
              >
                去输入目标设备信任码
              </button>
            </div>
          ) : !allowRemoteEffective ? (
            <div className="p-4 rounded border border-outline-variant bg-background/60 flex flex-col items-center gap-3 text-center">
              <span
                className="material-symbols-outlined text-[32px] text-on-surface-variant"
                aria-hidden="true"
              >
                desktop_access_disabled
              </span>
              <p className="font-body text-body-sm text-on-surface-variant">
                本机当前未开启「允许本机被远程」，开启后即可生成 180 秒有效的扫码二维码与 6 位信任码。
              </p>
              {hostRuntimeStatus?.summary &&
                (hostRuntimeStatus.degradation || hostRuntimeStatus.missing_permissions.length > 0) && (
                  <p className="font-body text-body-sm text-error leading-relaxed">
                    {hostRuntimeStatus.summary}
                  </p>
                )}
              <button
                type="button"
                disabled={togglingAllowRemote}
                aria-busy={togglingAllowRemote}
                onClick={onToggleAllowRemote}
                className="px-4 py-1.5 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] disabled:opacity-60 transition-all duration-state-change"
              >
                {togglingAllowRemote ? "正在开启…" : "立即开启允许被远程"}
              </button>
            </div>
          ) : (
            <>
              {/* Grant Permission Preset Selector */}
              <div className="flex items-center justify-between gap-2 px-3 py-2 rounded border border-outline-variant bg-background/50">
                <span className="font-label text-label-sm text-on-surface">授予新设备权限</span>
                <div className="flex items-center gap-1.5" role="group" aria-label="授予新设备权限">
                  <button
                    type="button"
                    aria-pressed={preset === "full_control"}
                    onClick={() => setPreset("full_control")}
                    className={`px-2.5 py-1 rounded font-label text-label-sm transition-colors duration-state-change ${
                      preset === "full_control"
                        ? "bg-primary text-on-primary"
                        : "bg-surface border border-outline-variant text-on-surface-variant hover:text-on-surface"
                    }`}
                  >
                    完整控制
                  </button>
                  <button
                    type="button"
                    aria-pressed={preset === "view_only"}
                    onClick={() => setPreset("view_only")}
                    className={`px-2.5 py-1 rounded font-label text-label-sm transition-colors duration-state-change ${
                      preset === "view_only"
                        ? "bg-primary text-on-primary"
                        : "bg-surface border border-outline-variant text-on-surface-variant hover:text-on-surface"
                    }`}
                  >
                    仅观看
                  </button>
                </div>
              </div>

              {/* QR + 6-Digit Trust Code */}
              <div className="flex flex-col items-center gap-3 py-1">
                <div className="relative w-40 h-40 p-2.5 rounded-md border border-outline-variant bg-surface flex items-center justify-center">
                  {qrSvg ? (
                    <svg
                      role="img"
                      aria-label="瞬连局域网配对二维码"
                      viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                      className={`w-full h-full text-on-surface transition-opacity duration-state-change ${
                        loadingTicket || remainingSecs === 0 ? "opacity-30" : "opacity-100"
                      }`}
                      fill="currentColor"
                      shapeRendering="crispEdges"
                    >
                      <path d={qrSvg.path} />
                    </svg>
                  ) : (
                    <span className="font-body text-body-sm text-on-surface-variant">
                      {loadingTicket ? "生成中…" : "等待生成"}
                    </span>
                  )}
                  {ticket && remainingSecs === 0 && (
                    <button
                      type="button"
                      onClick={() => void generateTicket(preset)}
                      className="absolute inset-0 flex items-center justify-center bg-surface/85 font-label text-label-sm text-primary"
                    >
                      已过期 · 点击刷新
                    </button>
                  )}
                </div>

                {ticket && (
                  <div className="flex flex-col items-center gap-2">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handleCopyCode()}
                        aria-label={`复制 6 位信任码 ${formatSixDigitCode(ticket.code)}`}
                        className="inline-flex items-center gap-2 px-4 py-1.5 rounded bg-secondary text-on-secondary border border-primary/20 font-mono text-[22px] tracking-[0.18em] tabular-nums hover:opacity-90 transition-opacity duration-state-change"
                      >
                        <span>{formatSixDigitCode(ticket.code)}</span>
                        <span
                          className={`material-symbols-outlined text-[16px] ${
                            copiedKind === "code" ? "text-tertiary" : "text-primary"
                          }`}
                          aria-hidden="true"
                        >
                          {copiedKind === "code" ? "check" : "content_copy"}
                        </span>
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center justify-center gap-2 font-mono text-mono-xs text-on-surface-variant tabular-nums">
                      <span className="select-text">{hostState.local_ip}</span>
                      <span aria-hidden="true">·</span>
                      <span>{remainingSecs > 0 ? `${remainingSecs}s 后过期` : "已过期"}</span>
                      <span aria-hidden="true">·</span>
                      <button
                        type="button"
                        onClick={() => void handleCopyQrUri()}
                        className="text-primary hover:opacity-80 font-label"
                      >
                        {copiedKind === "uri" ? "已复制链接" : "复制配对链接"}
                      </button>
                      <span aria-hidden="true">·</span>
                      <button
                        type="button"
                        disabled={loadingTicket}
                        onClick={() => void generateTicket(preset)}
                        className="text-primary hover:opacity-80 disabled:opacity-40 font-label"
                      >
                        刷新
                      </button>
                    </div>

                    <p
                      role="status"
                      aria-live="polite"
                      className={`font-body text-body-sm min-h-[18px] ${
                        copiedKind === "failed" ? "text-error" : "text-tertiary"
                      } ${copyStatusText ? "opacity-100" : "opacity-0 select-none"} transition-opacity duration-state-change`}
                    >
                      {copyStatusText || " "}
                    </p>
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {/* Redeem Target Code Tab */}
        <form
          id={redeemPanelId}
          role="tabpanel"
          aria-labelledby={redeemTabId}
          hidden={tab !== "redeem"}
          onSubmit={(e) => void handleRedeem(e)}
          className="flex flex-col gap-3.5"
        >
          <div className="flex flex-col gap-1.5">
            <label htmlFor="lan-pair-target-ip" className="font-label text-label-sm text-on-surface">
              目标主机局域网 IP（粘贴配对链接时可留空）
            </label>
            <input
              id="lan-pair-target-ip"
              type="text"
              value={targetAddr}
              onChange={(e) => setTargetAddr(e.target.value)}
              placeholder="例如 192.168.1.88 或 10.0.0.12:48191"
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              className="w-full px-3 py-2 rounded bg-surface border border-outline-variant font-mono text-mono-sm text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none"
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label htmlFor="lan-pair-code" className="font-label text-label-sm text-on-surface">
              6 位信任码或二维码链接
            </label>
            <input
              id="lan-pair-code"
              type="text"
              value={codeInput}
              onChange={(e) => setCodeInput(e.target.value)}
              placeholder="输入 6 位数字（如 482-910）或 linkpulse://pair?..."
              aria-invalid={feedbackTone === "error" && Boolean(feedback) ? true : undefined}
              aria-describedby={feedback ? feedbackId : "lan-pair-redeem-hint"}
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              required
              className="w-full px-3 py-2 rounded bg-surface border border-outline-variant font-mono text-mono-sm text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none"
            />
          </div>

          <p id="lan-pair-redeem-hint" className="font-body text-body-sm text-on-surface-variant">
            配对完成后将固定目标设备证书指纹并自动刷新设备列表与选中该主机，下次局域网直连无需重复验证。
          </p>

          <button
            type="submit"
            disabled={redeeming}
            aria-busy={redeeming}
            className="w-full py-2 px-4 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] disabled:opacity-60 transition-all duration-state-change"
          >
            {redeeming ? "正在校验信任码…" : "配对并信任该设备"}
          </button>
        </form>

        {feedback && (
          <p
            id={feedbackId}
            role={feedbackTone === "error" ? "alert" : "status"}
            aria-live={feedbackTone === "error" ? "assertive" : "polite"}
            className={`select-text break-words font-body text-body-sm ${
              feedbackTone === "error"
                ? "px-3 py-2 rounded border border-error/25 bg-error-container/50 text-error text-left leading-relaxed"
                : "text-primary text-center"
            }`}
          >
            {feedback}
          </p>
        )}
      </div>

      <form
        method="dialog"
        className="px-5 py-3 border-t border-outline-variant bg-background/60 flex justify-end"
      >
        <button
          type="submit"
          value="close"
          className="px-4 py-1.5 rounded border border-outline-variant bg-surface text-on-surface font-label text-label-md hover:bg-surface-container-low transition-colors duration-state-change"
        >
          关闭
        </button>
      </form>
    </dialog>
  );
}
