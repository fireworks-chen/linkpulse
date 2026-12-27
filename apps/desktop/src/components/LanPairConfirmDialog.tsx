import { useEffect, useRef, useState } from "react";
import type { LanPairDecision, LanPairIncomingEvent } from "../types";
import { DeviceOsIcon } from "./BrandMark";

interface LanPairConfirmDialogProps {
  request: LanPairIncomingEvent | null;
  onRespond: (requestId: string, decision: LanPairDecision) => Promise<void>;
  onDismiss: () => void;
}

function shortFingerprint(spki: string): string {
  const clean = spki.replace(/^spki-/, "");
  if (clean.length <= 16) return spki;
  return `${clean.slice(0, 8)}…${clean.slice(-8)}`;
}

export function LanPairConfirmDialog({
  request,
  onRespond,
  onDismiss,
}: LanPairConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (request && !dialog.open) {
      dialog.showModal();
    } else if (!request && dialog.open) {
      dialog.close();
    }
  }, [request]);

  const handleDecision = async (decision: LanPairDecision) => {
    if (!request || submitting) return;
    setSubmitting(true);
    try {
      await onRespond(request.request_id, decision);
      onDismiss();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: "closerequest" } as Record<string, string>)}
      aria-labelledby="lan-pair-confirm-title"
      onCancel={(e) => {
        e.preventDefault();
        void handleDecision({ action: "reject" });
      }}
      onClose={() => {
        if (dialogRef.current) {
          dialogRef.current.returnValue = "";
        }
      }}
      className="lp-dialog p-0 m-auto w-[430px] max-w-[calc(100vw-32px)] rounded-md border border-outline-variant bg-surface text-on-surface shadow-lg overflow-hidden"
    >
      {request && (
        <>
          <div className="px-5 py-3.5 border-b border-outline-variant bg-background flex items-center gap-2.5">
            <span
              className="material-symbols-outlined text-[20px] text-primary"
              aria-hidden="true"
            >
              verified_user
            </span>
            <h1
              id="lan-pair-confirm-title"
              className="font-headline text-headline-md text-on-surface"
            >
              局域网连接确认
            </h1>
          </div>

          <div className="p-5 flex flex-col gap-4">
            <div className="flex items-center gap-3 px-3.5 py-3 rounded border border-outline-variant bg-background/60">
              <div className="w-9 h-9 rounded bg-surface border border-outline-variant flex items-center justify-center shrink-0">
                <DeviceOsIcon os={request.client_os} active offline={false} />
              </div>
              <div className="flex flex-col min-w-0">
                <span className="font-title text-title-sm text-on-surface truncate">
                  {request.client_name}
                </span>
                <span className="font-mono text-mono-xs text-on-surface-variant truncate">
                  证书指纹 {shortFingerprint(request.client_spki_sha256)}
                </span>
              </div>
            </div>

            <div className="px-4 py-4 rounded-md border border-primary/20 bg-secondary/70 flex flex-col items-center gap-1.5 text-center">
              <span className="font-label text-label-sm text-on-secondary">
                6 位安全核验码（SAS）
              </span>
              <span className="font-mono text-[28px] leading-tight tracking-[0.2em] text-primary tabular-nums">
                {request.sas_code}
              </span>
              <span className="font-body text-body-sm text-on-secondary/80">
                请核对对方屏幕显示的 6 位数字与此处完全一致
              </span>
            </div>

            <div className="flex flex-col gap-2">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleDecision({ action: "approve_full_control" })}
                className="w-full py-2 px-4 rounded bg-primary text-on-primary font-label text-label-md hover:opacity-90 active:scale-[0.98] disabled:opacity-60 transition-all duration-state-change"
              >
                允许完整控制
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleDecision({ action: "approve_view_only" })}
                className="w-full py-2 px-4 rounded border border-outline-variant bg-surface text-on-surface font-label text-label-md hover:bg-surface-container-low disabled:opacity-60 transition-colors duration-state-change"
              >
                仅允许观看（禁用键鼠输入）
              </button>
              <button
                type="button"
                autoFocus
                disabled={submitting}
                onClick={() => void handleDecision({ action: "reject" })}
                className="w-full py-2 px-4 rounded text-error font-label text-label-md hover:bg-error-container/70 disabled:opacity-60 transition-colors duration-state-change"
              >
                拒绝本次请求
              </button>
            </div>
          </div>
        </>
      )}
    </dialog>
  );
}
