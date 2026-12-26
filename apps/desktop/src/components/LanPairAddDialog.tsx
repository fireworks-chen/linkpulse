import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { encode as encodeQr } from "uqr";
import { createLanPairCode, redeemLanPairCode } from "../lib/tauriBridge";
import type {
  LanTrustCodeTicket,
  LocalHostState,
  PermissionPreset,
  TrustedHostRecord,
} from "../types";

interface LanPairAddDialogProps {
  open: boolean;
  hostState: LocalHostState;
  initialTargetAddr?: string;
  onToggleAllowRemote: () => void;
  onPairedHost: (record: TrustedHostRecord) => void;
  onNotify: (message: string) => void;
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

export function LanPairAddDialog({
  open,
  hostState,
  initialTargetAddr,
  onToggleAllowRemote,
  onPairedHost,
  onNotify,
  onClose,
}: LanPairAddDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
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

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    setFeedback("");
    if (initialTargetAddr) {
      setTargetAddr(initialTargetAddr);
      setTab("redeem");
    } else {
      setTab("share");
    }
  }, [open, initialTargetAddr]);

  const generateTicket = useCallback(
    async (selectedPreset: PermissionPreset) => {
      if (!hostState.allow_remote) {
        setTicket(null);
        return;
      }
      setLoadingTicket(true);
      setFeedback("");
      try {
        const created = await createLanPairCode(selectedPreset);
        setTicket(created);
      } catch (err) {
        setTicket(null);
        setFeedbackTone("error");
        setFeedback(err instanceof Error ? err.message : "生成局域网配对码失败");
      } finally {
        setLoadingTicket(false);
      }
    },
    [hostState.allow_remote]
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

  const handleCopyCode = async () => {
    if (!ticket) return;
    try {
      await navigator.clipboard?.writeText(ticket.code);
      onNotify(`已复制 6 位信任码：${formatSixDigitCode(ticket.code)}`);
    } catch {
      onNotify(`本机 6 位信任码：${formatSixDigitCode(ticket.code)}`);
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
      onPairedHost(record);
      setCodeInput("");
      dialogRef.current?.close();
    } catch (err) {
      setFeedbackTone("error");
      setFeedback(err instanceof Error ? err.message : "信任码配对失败");
    } finally {
      setRedeeming(false);
    }
  };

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
      className="lp-dialog p-0 m-auto w-[460px] max-w-[calc(100vw-32px)] rounded-md border border-outline-variant bg-surface text-on-surface shadow-lg overflow-hidden"
    >
      <div className="px-5 py-3.5 border-b border-outline-variant bg-background flex items-center justify-between">
        <div className="flex flex-col">
          <h1 id="lan-pair-add-title" className="font-headline text-headline-md text-on-surface">
            局域网配对与信任
          </h1>
          <span className="font-body text-body-sm text-on-surface-variant">
            免账号 · 基于证书指纹固定直连
          </span>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="关闭配对弹窗"
          className="inline-flex items-center justify-center w-7 h-7 rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-state-change"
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
        >
          <div
            className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[calc(50%-2px)] rounded-sm bg-surface shadow-sm"
            style={{ transform: tab === "share" ? "translateX(0%)" : "translateX(100%)" }}
            aria-hidden="true"
          />
          <button
            type="button"
            role="tab"
            aria-selected={tab === "share"}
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
            type="button"
            role="tab"
            aria-selected={tab === "redeem"}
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
        {tab === "share" && (
          <div className="flex flex-col gap-4">
            {!hostState.allow_remote ? (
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
                <button
                  type="button"
                  onClick={onToggleAllowRemote}
                  className="px-4 py-1.5 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
                >
                  立即开启允许被远程
                </button>
              </div>
            ) : (
              <>
                {/* Grant Permission Preset Selector */}
                <div className="flex items-center justify-between gap-2 px-3 py-2 rounded border border-outline-variant bg-background/50">
                  <span className="font-label text-label-sm text-on-surface">授予新设备权限</span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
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
                    <div className="flex flex-col items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handleCopyCode()}
                        title="点击复制 6 位信任码"
                        className="px-4 py-1.5 rounded bg-secondary text-on-secondary border border-primary/20 font-mono text-[22px] tracking-[0.2em] tabular-nums hover:opacity-90 transition-opacity duration-state-change"
                      >
                        {formatSixDigitCode(ticket.code)}
                      </button>
                      <div className="flex items-center gap-2 font-mono text-mono-xs text-on-surface-variant tabular-nums">
                        <span>{hostState.local_ip}</span>
                        <span>·</span>
                        <span>{remainingSecs > 0 ? `${remainingSecs}s 后过期` : "已过期"}</span>
                        <button
                          type="button"
                          disabled={loadingTicket}
                          onClick={() => void generateTicket(preset)}
                          className="text-primary hover:opacity-80 disabled:opacity-40 font-label"
                        >
                          刷新
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {/* Redeem Target Code Tab */}
        {tab === "redeem" && (
          <form onSubmit={(e) => void handleRedeem(e)} className="flex flex-col gap-3.5">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="lan-pair-target-ip" className="font-label text-label-sm text-on-surface">
                目标主机局域网 IP（粘贴二维码链接时可留空）
              </label>
              <input
                id="lan-pair-target-ip"
                type="text"
                value={targetAddr}
                onChange={(e) => setTargetAddr(e.target.value)}
                placeholder="例如 192.168.1.88"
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
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                required
                className="w-full px-3 py-2 rounded bg-surface border border-outline-variant font-mono text-mono-sm text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none"
              />
            </div>

            <p className="font-body text-body-sm text-on-surface-variant">
              配对完成后将固定目标设备证书指纹并写入本地信任库，下次局域网直连无需重复验证。
            </p>

            <button
              type="submit"
              disabled={redeeming}
              className="w-full py-2 px-4 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] disabled:opacity-60 transition-all duration-state-change"
            >
              {redeeming ? "正在校验信任码…" : "配对并信任该设备"}
            </button>
          </form>
        )}

        {feedback && (
          <p
            role="status"
            aria-live="polite"
            className={`font-body text-body-sm text-center ${
              feedbackTone === "error" ? "text-error" : "text-primary"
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
