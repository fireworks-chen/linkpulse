import { useEffect, useId, useRef, useState } from "react";
import { copyTextToClipboard } from "../lib/streamNegotiation";
import type { DiagnosticNotice } from "../types";

interface DiagnosticBannerProps {
  notice: DiagnosticNotice;
  onDismiss: () => void;
}

const LONG_TEXT_THRESHOLD = 72;
const AUTO_COLLAPSE_THRESHOLD = 260;

export function DiagnosticBanner({ notice, onDismiss }: DiagnosticBannerProps) {
  const bodyId = useId();
  const isLong = notice.message.length > LONG_TEXT_THRESHOLD || notice.message.includes("\n");
  const [expanded, setExpanded] = useState<boolean>(
    () => notice.message.length <= AUTO_COLLAPSE_THRESHOLD
  );
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [copyAnnouncement, setCopyAnnouncement] = useState("");
  const copyTimerRef = useRef<number | null>(null);
  const lastAnnouncementRef = useRef("");

  useEffect(() => {
    setExpanded(notice.message.length <= AUTO_COLLAPSE_THRESHOLD);
    setCopyState("idle");
    setCopyAnnouncement("");
  }, [notice.id, notice.message]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    if (copyTimerRef.current) {
      window.clearTimeout(copyTimerRef.current);
    }
    const ok = await copyTextToClipboard(notice.message);
    setCopyState(ok ? "copied" : "failed");

    // Ensure VoiceOver announces repeated copy confirmations cleanly.
    let msg = ok ? "已复制诊断信息" : "复制诊断信息失败";
    if (msg === lastAnnouncementRef.current) {
      msg += "\u00A0";
    }
    lastAnnouncementRef.current = msg;
    setCopyAnnouncement(msg);

    copyTimerRef.current = window.setTimeout(() => {
      setCopyState("idle");
      setCopyAnnouncement("");
    }, 2000);
  };

  const isError = notice.tone === "error";
  const isWarning = notice.tone === "warning";

  const containerStyle = isError
    ? "border-error/30 bg-error-container/55 text-on-surface"
    : isWarning
      ? "border-primary/25 bg-secondary/75 text-on-surface"
      : "border-outline-variant bg-background text-on-surface";

  const iconColor = isError ? "text-error" : "text-primary";
  const iconName = isError ? "error" : isWarning ? "info" : "article";

  return (
    <section
      role={isError ? "alert" : "status"}
      aria-live={isError ? "assertive" : "polite"}
      aria-labelledby={`${bodyId}-title`}
      className={`rounded-md border px-4 py-3 flex flex-col gap-2 ${containerStyle}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={`material-symbols-outlined text-[18px] shrink-0 ${iconColor}`}
            aria-hidden="true"
          >
            {iconName}
          </span>
          <h2 id={`${bodyId}-title`} className="font-label text-label-md text-on-surface truncate">
            {notice.title}
          </h2>
          <span className="font-mono text-mono-xs text-on-surface-variant tabular-nums shrink-0">
            {notice.timestamp}
          </span>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {isLong && (
            <button
              type="button"
              aria-expanded={expanded}
              aria-controls={bodyId}
              onClick={() => setExpanded((prev) => !prev)}
              className="inline-flex items-center gap-1 min-h-[26px] px-2 py-0.5 rounded border border-outline-variant/80 bg-surface/90 text-on-surface-variant hover:text-on-surface hover:bg-surface font-label text-label-sm transition-colors duration-state-change"
            >
              <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                {expanded ? "expand_less" : "expand_more"}
              </span>
              <span>{expanded ? "收起" : "展开全文"}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => void handleCopy()}
            aria-label={copyState === "copied" ? "已复制诊断信息" : "复制诊断信息"}
            data-copied={copyState === "copied" ? "" : undefined}
            data-failed={copyState === "failed" ? "" : undefined}
            className="inline-flex items-center gap-1 min-h-[26px] px-2 py-0.5 rounded border border-outline-variant/80 bg-surface/90 text-on-surface hover:bg-surface font-label text-label-sm transition-colors duration-state-change"
          >
            <span
              className={`material-symbols-outlined text-[14px] ${
                copyState === "copied"
                  ? "text-tertiary"
                  : copyState === "failed"
                    ? "text-error"
                    : "text-on-surface-variant"
              }`}
              aria-hidden="true"
            >
              {copyState === "copied"
                ? "check"
                : copyState === "failed"
                  ? "warning"
                  : "content_copy"}
            </span>
            <span>
              {copyState === "copied"
                ? "已复制"
                : copyState === "failed"
                  ? "复制失败"
                  : "复制"}
            </span>
          </button>

          <span role="status" className="visually-hidden">
            {copyAnnouncement}
          </span>

          <button
            type="button"
            onClick={onDismiss}
            aria-label="关闭诊断提示"
            className="inline-flex items-center justify-center min-w-[26px] min-h-[26px] rounded text-on-surface-variant hover:bg-surface/80 hover:text-on-surface transition-colors duration-state-change"
          >
            <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
              close
            </span>
          </button>
        </div>
      </div>

      <p
        id={bodyId}
        className={`select-text whitespace-pre-wrap break-words font-body text-body-sm leading-relaxed text-on-surface/95 ${
          expanded ? "" : "line-clamp-2"
        }`}
      >
        {notice.message}
      </p>
    </section>
  );
}
