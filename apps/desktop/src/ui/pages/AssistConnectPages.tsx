import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Badge,
  Button,
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogHeader,
  DialogTitle,
  Input,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Switch,
  UtilityCard,
  useToast,
} from "../kit";
import { motion } from "motion/react";
import {
  Check,
  ChevronDown,
  Circle,
  CircleAlert,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  QrCode,
  RefreshCw,
  Settings,
  ShieldCheck,
  ShieldOff,
  Star,
  Trash2,
  X,
} from "lucide-react";
import { copyTextToClipboard } from "../../lib/streamNegotiation";
import {
  createLanPairCode,
  HOST_TOOL_CONSENT_OPTIONS,
  isTauriRuntime,
  normalizeToolPermission,
  redeemLanPairCode,
} from "../../lib/tauriBridge";
import {
  SESSION_PERMISSION_CONTROL_ONLY,
  SESSION_PERMISSION_VIEW_ONLY,
  TOOL_PERMISSION_NONE,
  type LanPairDecision,
  type LanTrustCodeTicket,
  type PermissionPreset,
  type ToolPermission,
} from "../../types";
import {
  buildQrSvgPath,
  formatId,
  formatSixDigitCode,
  isHostControllerOnly,
  OsTile,
  Segment,
  shortSpki,
  useDesktopUi,
} from "../OsIcon";
import { desktopStore, useDesktopStore, type DesktopStore } from "../store";
import type { AppNavActions, SessionConnectionStage } from "../types";

export function ProgressSteps({
  step,
  steps = ["正在连接目标主机", "完成证书与安全配对", "启动原生 GPU 渲染窗口", "等待首帧画面呈现"],
}: {
  step: number;
  steps?: readonly string[];
}) {
  return (
    <div className="steps" aria-live="polite">
      {steps.map((text, i) => (
        <div key={text} className={step >= i ? "current" : ""}>
          {step > i ? (
            <Check size={16} strokeWidth={2.2} className="done" />
          ) : step === i ? (
            <LoaderCircle size={16} strokeWidth={2} className="animate-spin" />
          ) : (
            <Circle size={16} strokeWidth={1.8} />
          )}
          <span>{text}</span>
        </div>
      ))}
    </div>
  );
}

/** Splits a localized diagnostic error into user-facing summary + collapsible raw details. */
function splitDiagnosticError(raw: string): { summary: string; detail: string | null } {
  const trimmed = raw.trim();
  const match = trimmed.match(/^(.*?)[（(]\s*原始错误[:：]\s*([\s\S]+?)[）)]$/);
  if (match) {
    const summary = match[1].trim().replace(/[。；;，,]+$/, "") + "。";
    const detail = match[2].trim();
    if (summary.length > 1 && detail.length > 0) {
      return { summary, detail };
    }
  }
  return { summary: trimmed, detail: null };
}

function stageToProgressStep(stage: SessionConnectionStage): number {
  switch (stage) {
    case "connecting":
      return 0;
    case "pairing":
      return 1;
    case "launching":
      return 2;
    case "streaming":
    case "recovering":
      return 3;
    case "presented":
      return 4;
    default:
      return 0;
  }
}

export function StartAssistPage({ nav }: { nav: AppNavActions }) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const { showToast } = useToast();

  const [partner, setPartner] = useState("");
  const [tempCodeInput, setTempCodeInput] = useState("");
  const [visible, setVisible] = useState(false);
  const [ticketScope, setTicketScope] = useState<"仅观看" | "完整控制">("仅观看");
  const [busyConfig, setBusyConfig] = useState(false);
  const [creatingTicket, setCreatingTicket] = useState(false);
  const [revokingTicket, setRevokingTicket] = useState(false);
  const [redeeming, setRedeeming] = useState(false);
  const [redeemError, setRedeemError] = useState("");
  const [remainingSecs, setRemainingSecs] = useState(0);

  const assistUnavailable = store.unavailableCommands.includes("assist_get_identity");
  const identity = ui.assistIdentityState;
  const ticket = ui.assistTicketState;
  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const allowRemote = hostStatus?.allow_remote ?? store.localHost.allow_remote;
  const allowAssist = Boolean(identity?.allow_assist && allowRemote && !controllerOnly);
  const codeMode = identity?.code_mode ?? "temporary";
  const selfNineCode = identity?.nine_digit_code ? formatId(identity.nine_digit_code) : "";
  const detectClipboard = Boolean(ui.desktopPrefsState?.detect_clipboard_device_id);

  useEffect(() => {
    if (!ticket) {
      setRemainingSecs(0);
      return;
    }
    const sync = () => {
      const diff = Math.max(0, Math.floor((Date.parse(ticket.expires_at) - Date.now()) / 1000));
      setRemainingSecs(diff);
    };
    sync();
    const timer = window.setInterval(sync, 1000);
    return () => window.clearInterval(timer);
  }, [ticket]);

  const cleanPartnerDigits = partner.replace(/\D/g, "");
  const cleanTemp = tempCodeInput.trim().toUpperCase();
  const isSelfCode = Boolean(selfNineCode && partner === selfNineCode);
  const canSubmitRedeem =
    cleanPartnerDigits.length === 9 && cleanTemp.length >= 6 && !isSelfCode && !redeeming;

  const handleToggleAssist = async (checked: boolean) => {
    if (busyConfig) return;
    setBusyConfig(true);
    try {
      if (checked && !allowRemote && !controllerOnly) {
        await ui.toggleAllowRemote(true);
      }
      await ui.updateAssistConfig(checked, codeMode);
    } catch {
      // Toast surfaced in context
    } finally {
      setBusyConfig(false);
    }
  };

  const handleToggleCodeMode = async () => {
    if (busyConfig || assistUnavailable || controllerOnly) return;
    setBusyConfig(true);
    try {
      const nextMode = codeMode === "manual_only" ? "temporary" : "manual_only";
      await ui.updateAssistConfig(identity?.allow_assist ?? true, nextMode);
    } catch {
      // Toast surfaced in context
    } finally {
      setBusyConfig(false);
    }
  };

  const handleCreateTicket = async () => {
    if (creatingTicket) return;
    setCreatingTicket(true);
    try {
      const perm =
        ticketScope === "完整控制"
          ? {
              ...SESSION_PERMISSION_CONTROL_ONLY,
              tools: { ...SESSION_PERMISSION_CONTROL_ONLY.tools },
            }
          : {
              ...SESSION_PERMISSION_VIEW_ONLY,
              tools: { ...SESSION_PERMISSION_VIEW_ONLY.tools },
            };
      await ui.createAssistCodeTicket(perm, 1800);
      setVisible(true);
    } catch {
      // Toast surfaced in context
    } finally {
      setCreatingTicket(false);
    }
  };

  const handleRevokeTicket = async () => {
    if (!ticket || revokingTicket) return;
    setRevokingTicket(true);
    try {
      await ui.revokeAssistCodeTicket(ticket.assist_id);
    } catch {
      // Toast surfaced in context
    } finally {
      setRevokingTicket(false);
    }
  };

  const handleShareCopy = async () => {
    if (!selfNineCode) return;
    const shareText = ticket
      ? `瞬连 LinkPulse 远程协助\n设备 ID：${selfNineCode}\n临时验证码：${ticket.temp_code}`
      : `瞬连 LinkPulse 远程协助\n设备 ID：${selfNineCode}`;
    const ok = await copyTextToClipboard(shareText);
    showToast(
      ok
        ? ticket
          ? "已复制设备 ID 与临时验证码"
          : "已复制本设备协助 ID"
        : "无法访问剪贴板，请手动复制",
      { type: ok ? "success" : "error" }
    );
  };

  const handleRedeemSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!canSubmitRedeem) return;
    setRedeeming(true);
    setRedeemError("");
    try {
      await ui.redeemAssistCode(cleanPartnerDigits, cleanTemp);
      setTempCodeInput("");
    } catch (err) {
      setRedeemError(err instanceof Error ? err.message : "远程协助凭据兑换失败");
    } finally {
      setRedeeming(false);
    }
  };

  return (
    <div className="lp-page">
      <h1 className="lp-page-title mb-6">远程协助</h1>

      {assistUnavailable && (
        <UtilityCard role="status" className="mb-5 px-5 py-3.5 lp-caption">
          远程协助服务尚未在当前客户端启用。局域网设备可直接使用 6 位信任码完成直连配对。
        </UtilityCard>
      )}

      {/* Stitch 07 Card 1: 本设备 */}
      <UtilityCard className="mb-5">
        <div className="px-6 py-4 flex items-center justify-between gap-3 border-b border-[var(--lp-divider-soft)]">
          <strong className="lp-card-title">本设备</strong>
          <div className="flex items-center gap-3 text-[13px] text-[var(--lp-ink-48)]">
            <span>允许他人远程协助</span>
            <Switch
              checked={allowAssist}
              disabled={assistUnavailable || controllerOnly || busyConfig}
              aria-label="允许他人远程协助"
              onChange={(checked) => void handleToggleAssist(checked)}
            />
          </div>
        </div>

        <div className="px-6 py-6 flex flex-wrap items-center justify-between gap-5">
          <div>
            <div className="lp-fine mb-2">本设备 9 位协助 ID</div>
            <div className="font-display lp-mono text-[30px] font-semibold tracking-[-0.374px] leading-tight text-[var(--lp-ink)]">
              {selfNineCode || (assistUnavailable ? "— — —" : "获取中…")}
            </div>
          </div>

          <div className="min-w-[210px]">
            <button
              type="button"
              disabled={busyConfig || assistUnavailable || controllerOnly}
              onClick={() => void handleToggleCodeMode()}
              className="border-0 bg-transparent p-0 text-[12px] text-[var(--lp-ink-48)] hover:text-[var(--lp-ink)] mb-2 inline-flex items-center gap-1"
            >
              <span>
                验证方式：{codeMode === "manual_only" ? "手动确认连接" : "仅使用临时验证码"}
              </span>
              <ChevronDown size={13} />
            </button>

            {allowAssist && codeMode === "temporary" ? (
              <>
                <div className="flex items-center gap-2">
                  {ticket ? (
                    <>
                      <span className="lp-mono text-[22px] font-semibold tracking-[0.14em] text-[var(--lp-ink)]">
                        {visible ? ticket.temp_code : "••••••"}
                      </span>
                      <Button
                        variant="circle"
                        className="!w-8 !h-8"
                        title={visible ? "隐藏验证码" : "显示验证码"}
                        aria-label={visible ? "隐藏验证码" : "显示验证码"}
                        onClick={() => setVisible((v) => !v)}
                      >
                        {visible ? <EyeOff size={14} /> : <Eye size={14} />}
                      </Button>
                      <Button
                        variant="circle"
                        className="!w-8 !h-8"
                        title="重新签发验证码"
                        aria-label="重新签发验证码"
                        disabled={creatingTicket}
                        onClick={() => void handleCreateTicket()}
                      >
                        <RefreshCw size={14} className={creatingTicket ? "animate-spin" : ""} />
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="pearl"
                      size="sm"
                      disabled={assistUnavailable || creatingTicket}
                      onClick={() => void handleCreateTicket()}
                    >
                      <KeyRound size={13} />
                      {creatingTicket ? "生成中…" : "生成临时验证码"}
                    </Button>
                  )}

                  <Popover>
                    <PopoverTrigger asChild>
                      <Button
                        variant="circle"
                        className="!w-8 !h-8"
                        title="协助验证码设置"
                        aria-label="协助验证码设置"
                      >
                        <Settings size={14} />
                      </Button>
                    </PopoverTrigger>
                    <PopoverContent align="end" className="w-64 p-4">
                      <div className="flex flex-col gap-3 text-[12.5px]">
                        <div className="between">
                          <span className="text-[var(--lp-ink-48)]">票据权限</span>
                          <Segment
                            items={["仅观看", "完整控制"] as const}
                            value={ticketScope}
                            onChange={setTicketScope}
                          />
                        </div>
                        {ticket && (
                          <div className="flex items-center justify-between pt-2.5 border-t border-[var(--lp-divider-soft)]">
                            <span className="text-[var(--lp-ink-48)]">
                              {ticket.allowed_permissions.input ? "完整控制" : "仅观看"} ·{" "}
                              {remainingSecs > 0 ? `${remainingSecs}s` : "已过期"}
                            </span>
                            <button
                              type="button"
                              disabled={revokingTicket}
                              onClick={() => void handleRevokeTicket()}
                              className="border-0 bg-transparent p-0 error text-[12px] inline-flex items-center gap-1"
                            >
                              <ShieldOff size={12} />
                              {revokingTicket ? "撤销中…" : "立即撤销"}
                            </button>
                          </div>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            ui.openLanPairModal(controllerOnly ? "redeem" : "share")
                          }
                          className="link justify-start inline-flex items-center gap-1.5 text-[12px] pt-2 border-t border-[var(--lp-divider-soft)]"
                        >
                          <QrCode size={13} />
                          局域网信任码配对
                        </button>
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
                <div className="lp-fine mt-1.5">
                  {ticket && remainingSecs > 0
                    ? `每次远控结束刷新 · 剩余 ${Math.ceil(remainingSecs / 60)} 分钟`
                    : "每次远控结束刷新"}
                </div>
              </>
            ) : (
              <div className="lp-caption py-1">
                {controllerOnly
                  ? "当前仅支持主控模式"
                  : allowAssist
                    ? "对方发起连接时需在本机手动确认"
                    : "开启远程协助后可生成临时验证码"}
              </div>
            )}
          </div>

          <Button
            variant="primary"
            size="md"
            disabled={!selfNineCode}
            onClick={() => void handleShareCopy()}
          >
            复制并分享
          </Button>
        </div>
      </UtilityCard>

      {/* Stitch 07 Card 2: 远控伙伴设备 */}
      <UtilityCard>
        <div className="px-6 py-4 border-b border-[var(--lp-divider-soft)]">
          <strong className="lp-card-title block">远控伙伴设备</strong>
          <span className="lp-caption mt-1 block">
            通过其他设备的【设备ID】及【设备验证码】启动远程控制
          </span>
        </div>

        <form onSubmit={(e) => void handleRedeemSubmit(e)} className="px-6 py-5 border-b border-[var(--lp-divider-soft)]">
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[180px]">
              <div className="text-[12.5px] font-semibold text-[var(--lp-ink-80)] mb-2">伙伴的设备ID</div>
              <Input
                inputSize="lg"
                className="partner-input"
                inputMode="numeric"
                aria-label="伙伴 9 位设备 ID"
                placeholder="请输入设备ID"
                value={partner}
                onChange={(e) => {
                  setPartner(formatId(e.target.value));
                  setRedeemError("");
                }}
                onPaste={(e) => {
                  if (detectClipboard) {
                    const match = e.clipboardData.getData("text").match(/\d{3} ?\d{3} ?\d{3}/);
                    if (match) {
                      e.preventDefault();
                      setPartner(formatId(match[0]));
                    }
                  }
                }}
              />
            </div>
            <div className="w-[164px] shrink-0">
              <div className="text-[12.5px] font-semibold text-[var(--lp-ink-80)] mb-2">验证码</div>
              <Input
                inputSize="lg"
                className="code-input"
                aria-label="6 位临时协助验证码"
                autoComplete="one-time-code"
                placeholder="6 位验证码"
                value={tempCodeInput}
                onChange={(e) => {
                  setTempCodeInput(
                    e.target.value
                      .replace(/[^a-z0-9]/gi, "")
                      .toUpperCase()
                      .slice(0, 8)
                  );
                  setRedeemError("");
                }}
              />
            </div>
            <Button
              type="submit"
              variant="primary"
              size="lg"
              disabled={!canSubmitRedeem}
              loading={redeeming}
              loadingText="连接中…"
            >
              连接
            </Button>
          </div>

          {isSelfCode && <p className="error text-[12px] mt-2.5 mb-0">不能输入本机的协助 ID</p>}
          {redeemError && (
            <p role="alert" className="error text-[12px] mt-2.5 mb-0 break-words">
              {redeemError}
            </p>
          )}
        </form>

        <div className="px-6 py-5">
          <div className="flex items-center justify-between mb-3.5">
            <span className="text-[13px] font-semibold text-[var(--lp-ink)]">最近连接</span>
            {nav.recentAssistIds.length > 0 && (
              <button
                type="button"
                onClick={nav.clearRecentAssist}
                className="border-0 bg-transparent p-0 text-[12.5px] text-[var(--lp-ink-48)] hover:text-[var(--lp-ink)] inline-flex items-center gap-1"
              >
                <Trash2 size={13} />
                清除记录
              </button>
            )}
          </div>

          {nav.recentAssistIds.length === 0 ? (
            <p className="lp-caption py-2 m-0">
              暂无最近连接记录，成功协助后将显示在此处
            </p>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {nav.recentAssistIds.map((code) => {
                const digits = code.replace(/\D/g, "");
                const fav = ui.favoritesState.find(
                  (f) =>
                    f.device_id === digits ||
                    f.nine_digit_code?.replace(/\D/g, "") === digits
                );
                const d = nav.target(code);
                return (
                  <div
                    key={code}
                    className="h-[38px] px-3.5 rounded-full border border-[var(--lp-hairline)] bg-[var(--lp-pearl)] hover:border-[var(--lp-primary-focus)] flex items-center justify-between gap-1.5 text-[12.5px] text-[var(--lp-ink)]"
                  >
                    <button
                      type="button"
                      title={fav ? "取消收藏" : "收藏设备"}
                      onClick={() => {
                        if (fav) {
                          void ui.removePartnerFavorite(fav.device_id).catch(() => {});
                        } else {
                          void ui
                            .addPartnerFavorite({
                              device_id: digits || code,
                              nine_digit_code: digits.length === 9 ? digits : null,
                              name: d.name,
                              remark: d.name,
                              os: d.os,
                            })
                            .catch(() => {});
                        }
                      }}
                      className={`border-0 bg-transparent p-0 inline-flex ${
                        fav ? "text-[var(--lp-primary)]" : "text-[var(--lp-ink-48)] hover:text-[var(--lp-primary)]"
                      }`}
                    >
                      <Star size={12} fill={fav ? "currentColor" : "none"} />
                    </button>
                    <button
                      type="button"
                      onClick={() => setPartner(code)}
                      title="填入伙伴设备 ID"
                      className="border-0 bg-transparent p-0 lp-mono text-[12.5px] truncate flex-1 text-center text-[var(--lp-ink)]"
                    >
                      {digits || code}
                    </button>
                    <button
                      type="button"
                      title="移除记录"
                      aria-label="移除记录"
                      onClick={() => nav.removeRecentAssist(code)}
                      className="border-0 bg-transparent p-0 text-[var(--lp-ink-48)] hover:text-[var(--lp-ink)] inline-flex"
                    >
                      <X size={12} />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </UtilityCard>
    </div>
  );
}

/** Admin Surface ④: LAN QR & 6-Digit Trust Code Share/Redeem Modal using Darwin UI & `uqr`. */
function LanPairModal({ nav }: { nav: AppNavActions }) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const { showToast } = useToast();

  const { open, tab: initialTab, targetAddr: initialTargetAddr } = ui.lanPairModal;
  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const allowRemote = hostStatus?.allow_remote ?? store.localHost.allow_remote;

  const [tab, setTab] = useState<"本机配对码" | "输入信任码添加">("本机配对码");
  const [preset, setPreset] = useState<PermissionPreset>("full_control");
  const [ticket, setTicket] = useState<LanTrustCodeTicket | null>(null);
  const [loadingTicket, setLoadingTicket] = useState(false);
  const [remainingSecs, setRemainingSecs] = useState(0);
  const [togglingRemote, setTogglingRemote] = useState(false);

  const [targetAddr, setTargetAddr] = useState("");
  const [codeInput, setCodeInput] = useState("");
  const [redeeming, setRedeeming] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [feedbackTone, setFeedbackTone] = useState<"info" | "error">("info");

  const reqSeqRef = useRef(0);

  useEffect(() => {
    if (!open) return;
    setFeedback("");
    if (initialTargetAddr) {
      setTargetAddr(initialTargetAddr);
      setTab("输入信任码添加");
    } else {
      setTargetAddr("");
      setTab(controllerOnly || initialTab === "redeem" ? "输入信任码添加" : "本机配对码");
    }
  }, [open, initialTab, initialTargetAddr, controllerOnly]);

  const generateTicket = useCallback(
    async (selectedPreset: PermissionPreset) => {
      if (!allowRemote || controllerOnly) {
        setTicket(null);
        return;
      }
      const seq = ++reqSeqRef.current;
      setLoadingTicket(true);
      setFeedback("");
      try {
        const created = await createLanPairCode(selectedPreset);
        if (seq !== reqSeqRef.current) return;
        setTicket(created);
      } catch (err) {
        if (seq !== reqSeqRef.current) return;
        setTicket(null);
        setFeedbackTone("error");
        setFeedback(err instanceof Error ? err.message : "生成局域网信任配对码失败");
      } finally {
        if (seq === reqSeqRef.current) {
          setLoadingTicket(false);
        }
      }
    },
    [allowRemote, controllerOnly]
  );

  useEffect(() => {
    if (!open || tab !== "本机配对码") return;
    void generateTicket(preset);
  }, [open, tab, preset, generateTicket]);

  useEffect(() => {
    if (!open || !ticket) {
      setRemainingSecs(0);
      return;
    }
    const sync = () => {
      const diff = Math.max(0, Math.floor((Date.parse(ticket.expires_at) - Date.now()) / 1000));
      setRemainingSecs(diff);
    };
    sync();
    const timer = window.setInterval(sync, 1000);
    return () => window.clearInterval(timer);
  }, [open, ticket]);

  const qrSvg = useMemo(() => (ticket ? buildQrSvgPath(ticket.qr_uri) : null), [ticket]);

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyTextToClipboard(text);
    showToast(ok ? `已复制${label}` : "复制失败，请手动选中复制", {
      type: ok ? "success" : "error",
    });
  };

  const handleRedeem = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const cleanCode = codeInput.trim();
    if (!cleanCode || redeeming) {
      setFeedbackTone("error");
      setFeedback("请输入 6 位数字信任码或完整配对链接");
      return;
    }
    setRedeeming(true);
    setFeedback("");
    try {
      const record = await redeemLanPairCode(cleanCode, targetAddr.trim() || undefined);
      await ui.syncAuthAndHydrate();
      showToast(`已成功配对并固定信任：${record.name}`, { type: "success" });
      setCodeInput("");
      setTargetAddr("");
      ui.closeLanPairModal();
      nav.navigate({ kind: "device", deviceId: record.device_id });
    } catch (err) {
      setFeedbackTone("error");
      setFeedback(err instanceof Error ? err.message : "兑换局域网信任码失败");
    } finally {
      setRedeeming(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) ui.closeLanPairModal();
      }}
    >
      <DialogContent size="md" className="sheet bg-white">
        <DialogClose />
        <DialogHeader>
          <DialogTitle>局域网设备配对与信任码</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <div className="form">
            <p className="meta">
              适用于跨子网或 mDNS 不可用场景，基于 6 位一次性信任码与 SPKI 证书指纹固定直连。
            </p>
            <Segment
              items={["本机配对码", "输入信任码添加"] as const}
              value={tab}
              onChange={(next) => {
                setTab(next);
                setFeedback("");
              }}
            />

            {tab === "本机配对码" ? (
              controllerOnly ? (
                <div className="form items-center text-center py-4">
                  <p className="meta">
                    {hostStatus?.summary ||
                      "本机当前处于「仅主控模式」，暂不支持生成被控配对码。可切换到右侧输入其他主机的 IP 与 6 位信任码。"}
                  </p>
                  <Button variant="primary" onClick={() => setTab("输入信任码添加")}>
                    前往输入目标设备信任码
                  </Button>
                </div>
              ) : !allowRemote ? (
                <div className="form items-center text-center py-4">
                  <p className="meta">
                    本机当前未开启「允许本机被远程」，开启后即可生成 180 秒有效的局域网扫码二维码与 6 位信任码。
                  </p>
                  <Button
                    variant="primary"
                    loading={togglingRemote}
                    loadingText="正在开启…"
                    onClick={async () => {
                      setTogglingRemote(true);
                      try {
                        await ui.toggleAllowRemote(true);
                      } finally {
                        setTogglingRemote(false);
                      }
                    }}
                  >
                    立即开启允许被远程
                  </Button>
                </div>
              ) : (
                <div className="form items-center">
                  <div className="between w-full">
                    <span className="meta">授予新设备权限</span>
                    <Segment
                      items={["完整控制", "仅观看"] as const}
                      value={preset === "view_only" ? "仅观看" : "完整控制"}
                      onChange={(label) =>
                        setPreset(label === "仅观看" ? "view_only" : "full_control")
                      }
                    />
                  </div>

                  <div className="relative w-44 h-44 p-2.5 rounded-[14px] border border-[var(--lp-hairline)] flex items-center justify-center bg-[var(--lp-canvas)]">
                    {qrSvg ? (
                      <svg
                        role="img"
                        aria-label="瞬连局域网配对二维码"
                        viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                        className={`w-full h-full transition-opacity ${
                          loadingTicket || remainingSecs === 0 ? "opacity-30" : "opacity-100"
                        }`}
                        fill="var(--lp-ink)"
                        shapeRendering="crispEdges"
                      >
                        <path d={qrSvg.path} />
                      </svg>
                    ) : (
                      <span className="meta">{loadingTicket ? "生成中…" : "等待生成"}</span>
                    )}
                    {ticket && remainingSecs === 0 && (
                      <button
                        type="button"
                        onClick={() => void generateTicket(preset)}
                        className="absolute inset-0 flex items-center justify-center bg-[var(--lp-canvas)]/90 font-semibold text-[var(--lp-primary)]"
                      >
                        已过期 · 点击刷新
                      </button>
                    )}
                  </div>

                  {ticket && (
                    <div className="flex flex-col items-center gap-2 w-full">
                      <button
                        type="button"
                        onClick={() => void handleCopy(ticket.code, "6 位信任码")}
                        className="inline-flex items-center gap-2 px-5 py-2 rounded-full border border-[var(--lp-hairline)] bg-[var(--lp-parchment)] lp-mono text-2xl font-semibold tracking-widest text-[var(--lp-ink)] hover:border-[var(--lp-primary-focus)] transition-colors"
                        title="点击复制 6 位信任码"
                      >
                        <span>{formatSixDigitCode(ticket.code)}</span>
                        <Copy size={15} className="text-[var(--lp-ink-48)]" />
                      </button>
                      <div className="flex flex-wrap items-center justify-center gap-2 meta mono">
                        <span>{store.localHost.local_ip}</span>
                        <span>·</span>
                        <span>{remainingSecs > 0 ? `${remainingSecs}s 后过期` : "已过期"}</span>
                        <span>·</span>
                        <button
                          type="button"
                          className="link"
                          onClick={() => void handleCopy(ticket.qr_uri, "配对链接")}
                        >
                          复制配对链接
                        </button>
                        <span>·</span>
                        <button
                          type="button"
                          className="link"
                          disabled={loadingTicket}
                          onClick={() => void generateTicket(preset)}
                        >
                          刷新
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )
            ) : (
              <form className="form" onSubmit={(e) => void handleRedeem(e)}>
                <label>
                  目标主机局域网 IP（粘贴 linkpulse:// 链接时可留空）
                  <Input
                    value={targetAddr}
                    onChange={(e) => setTargetAddr(e.target.value)}
                    placeholder="例如 192.168.1.88 或 10.0.0.12:48191"
                    spellCheck={false}
                  />
                </label>
                <label>
                  6 位信任码或二维码链接
                  <Input
                    required
                    autoFocus
                    value={codeInput}
                    onChange={(e) => {
                      setCodeInput(e.target.value);
                      setFeedback("");
                    }}
                    placeholder="输入 6 位数字（如 482-910）或 linkpulse://pair?..."
                    spellCheck={false}
                  />
                </label>
                <p className="meta">
                  配对完成后将固定目标主机 SPKI 证书指纹并自动刷新设备列表，后续局域网直连无需重复确认。
                </p>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!codeInput.trim() || redeeming}
                  loading={redeeming}
                  loadingText="正在校验信任码…"
                >
                  配对并信任该设备
                </Button>
              </form>
            )}

            {feedback && (
              <p
                role={feedbackTone === "error" ? "alert" : "status"}
                className={feedbackTone === "error" ? "error break-words" : "meta text-center"}
              >
                {feedback}
              </p>
            )}
          </div>
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

/** Returns the least-privilege default tool consent (all 6 tools disabled). */
export function createDefaultLanPairToolConsent(): ToolPermission {
  return { ...TOOL_PERMISSION_NONE };
}

/** Immutably updates a single tool-consent flag in the LAN pairing dialog. */
export function toggleLanPairToolConsent(
  current: ToolPermission,
  key: keyof ToolPermission,
  checked: boolean
): ToolPermission {
  return {
    ...normalizeToolPermission(current),
    [key]: Boolean(checked),
  };
}

/** Submits a host LAN pairing approval/rejection with explicit least-privilege tool consent (C03). */
export async function submitLanPairDecisionAction(
  store: Pick<DesktopStore, "respondToIncomingLanPair">,
  requestId: string,
  decision: LanPairDecision,
  selectedTools: ToolPermission
): Promise<ToolPermission> {
  const effectiveTools: ToolPermission =
    decision.action === "reject"
      ? { ...TOOL_PERMISSION_NONE }
      : normalizeToolPermission(selectedTools);
  await store.respondToIncomingLanPair(requestId, decision, effectiveTools);
  return effectiveTools;
}

export function ConnectionOverlays({
  nav,
  store: storeProp = desktopStore,
}: {
  nav: AppNavActions;
  store?: DesktopStore;
}) {
  const store = useDesktopStore(storeProp);
  const ui = useDesktopUi();
  const { showToast } = useToast();

  // 1. Real native connection progress & failure dialog (closed automatically on first_frame_presented)
  const conn = store.connection;
  const connOpen = Boolean(conn?.overlayVisible);
  const connTargetRaw = conn ? ui.getRawDevice(conn.targetDeviceId) : undefined;
  const connTargetUi = conn
    ? nav.devices.find((d) => d.id === conn.targetDeviceId) ?? nav.target(conn.targetDeviceId)
    : undefined;
  const [cancellingConn, setCancellingConn] = useState(false);

  // 2. Real incoming LAN pair SAS approval dialog (explicit least-privilege tool consent defaults to all false)
  const incomingPair = store.incomingLanPair;
  const incomingOpen = Boolean(incomingPair && !ui.lanPairIncomingHidden);
  const [pairSubmitting, setPairSubmitting] = useState(false);
  const [pairError, setPairError] = useState("");
  const [selectedTools, setSelectedTools] = useState<ToolPermission>(
    createDefaultLanPairToolConsent
  );

  // 3. Assist code prompt dialog (triggered from Favorites / Recent list)
  const assistOverlay = nav.overlay?.kind === "enter-code" ? nav.overlay : null;
  const [assistCode, setAssistCode] = useState("");
  const [assistSubmitting, setAssistSubmitting] = useState(false);
  const [assistError, setAssistError] = useState("");

  useEffect(() => {
    if (assistOverlay) {
      setAssistCode("");
      setAssistError("");
    }
  }, [assistOverlay]);

  useEffect(() => {
    setPairError("");
    setSelectedTools(createDefaultLanPairToolConsent());
  }, [incomingPair?.request_id]);

  const handleCancelConnection = async () => {
    if (cancellingConn || conn?.firstFramePresented) return;
    setCancellingConn(true);
    try {
      await storeProp.cancelConnection();
    } finally {
      setCancellingConn(false);
    }
  };

  const handleLanPairDecision = async (decision: LanPairDecision) => {
    if (!incomingPair || pairSubmitting) return;
    setPairSubmitting(true);
    setPairError("");
    try {
      const appliedTools = await submitLanPairDecisionAction(
        storeProp,
        incomingPair.request_id,
        decision,
        selectedTools
      );
      await ui.refreshTrustedLists();
      const grantedToolCount = Object.values(appliedTools).filter(Boolean).length;
      showToast(
        decision.action === "reject"
          ? "已拒绝该局域网配对请求"
          : decision.action === "approve_view_only"
            ? grantedToolCount > 0
              ? `已批准仅观看权限（含 ${grantedToolCount} 项显式工具权限）`
              : "已批准仅观看权限（未开放主机工具）"
            : grantedToolCount > 0
              ? `已批准完整控制权限（含 ${grantedToolCount} 项显式工具权限）`
              : "已批准完整控制权限（未开放主机工具）",
        { type: "info" }
      );
    } catch (err) {
      setPairError(err instanceof Error ? err.message : "响应局域网配对请求失败");
    } finally {
      setPairSubmitting(false);
    }
  };

  const handleAssistOverlaySubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!assistOverlay || assistCode.length < 6 || assistSubmitting) return;
    setAssistSubmitting(true);
    setAssistError("");
    try {
      await ui.redeemAssistCode(assistOverlay.device.deviceCode, assistCode);
    } catch (err) {
      setAssistError(err instanceof Error ? err.message : "验证码校验失败，请重试");
    } finally {
      setAssistSubmitting(false);
    }
  };

  const isFailed = conn?.stage === "failed";
  const connStep = conn ? stageToProgressStep(conn.stage) : 0;

  return (
    <>
      {/* 1. Real Native Connection Progress / Diagnostic Overlay */}
      <Dialog
        open={connOpen}
        onOpenChange={(open) => {
          if (!open) void handleCancelConnection();
        }}
      >
        <DialogContent size="sm" className="connect">
          <DialogClose />
          <div className="lp-connect-body">
            {conn && connTargetUi && (
              <motion.div
                className="lp-connect-stack"
                key={isFailed ? "failed" : "connecting"}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.16 }}
              >
                {isFailed ? (
                  <span className="lp-connect-icon-circle lp-connect-icon-circle-danger">
                    <CircleAlert size={24} />
                  </span>
                ) : (
                  <OsTile size="lg" os={connTargetRaw?.os ?? connTargetUi.os} accent />
                )}

                <div className="flex flex-col items-center gap-1.5">
                  <DialogTitle>
                    {isFailed
                      ? "连接失败"
                      : conn.viewOnly
                        ? "正在建立连接 · 仅观看"
                        : "正在建立原生远程连接"}
                  </DialogTitle>

                  <p className="meta lp-mono break-words m-0">
                    {connTargetUi.name} ·{" "}
                    {connTargetUi.ip !== "—" ? connTargetUi.ip : connTargetUi.deviceCode}
                  </p>
                </div>

                <div className="flex flex-wrap justify-center gap-2">
                  <Badge variant="secondary">{conn.viewOnly ? "仅观看" : "完整控制"}</Badge>
                  {conn.virtualDisplay && <Badge variant="info">虚拟屏</Badge>}
                  <Badge variant="secondary">
                    {isTauriRuntime() ? "原生 GPU 窗口" : "浏览器预览"}
                  </Badge>
                </div>

                {!isFailed ? (
                  <>
                    <div className="lp-connect-steps">
                      <ProgressSteps step={connStep} />
                    </div>
                    {conn.message && (
                      <p className="meta break-words m-0 px-1">{conn.message}</p>
                    )}
                    {!isTauriRuntime() && conn.stage === "streaming" && (
                      <div className="flex flex-col gap-2.5 w-full">
                        <small className="meta">
                          当前为纯浏览器预览模式，不会收到原生 GPU 首帧回执；桌面客户端运行态将在收到
                          first_frame_presented 后自动关闭此弹窗。
                        </small>
                        <Button
                          variant="primary"
                          fullWidth
                          onClick={() => {
                            nav.connected(connTargetUi, conn.viewOnly);
                          }}
                        >
                          打开浏览器预览视图
                        </Button>
                      </div>
                    )}
                  </>
                ) : (
                  (() => {
                    const fullErr =
                      conn.error || conn.message || "无法建立远程连接，请检查网络与主机运行态。";
                    const { summary, detail } = splitDiagnosticError(fullErr);
                    return (
                      <>
                        <div role="alert" className="lp-connect-error">
                          <p className="m-0">{summary}</p>
                          {detail && (
                            <details className="lp-connect-error-details">
                              <summary>
                                <ChevronDown size={13} />
                                <span>查看技术详情</span>
                              </summary>
                              <pre className="lp-connect-error-raw">{detail}</pre>
                            </details>
                          )}
                        </div>
                        <div className="flex gap-2.5 w-full">
                          <Button
                            variant="primary"
                            className="flex-1"
                            onClick={() => void ui.retryLastConnection()}
                          >
                            重试连接
                          </Button>
                          <Button
                            variant="pearl"
                            pill
                            onClick={async () => {
                              const ok = await copyTextToClipboard(fullErr);
                              showToast(ok ? "已复制错误诊断信息" : "复制失败", {
                                type: ok ? "success" : "error",
                              });
                            }}
                          >
                            复制诊断
                          </Button>
                        </div>
                      </>
                    );
                  })()
                )}

                <Button
                  variant={isFailed ? "ghost" : "pearl"}
                  pill
                  fullWidth
                  disabled={cancellingConn}
                  loading={cancellingConn}
                  loadingText="正在取消…"
                  onClick={() => void handleCancelConnection()}
                >
                  {isFailed ? "关闭" : "取消连接"}
                </Button>
              </motion.div>
            )}
          </div>
        </DialogContent>
      </Dialog>

      {/* 2. Real Incoming LAN Pair SAS Approval Dialog (C03 Explicit Host Tool Consent) */}
      <Dialog
        open={incomingOpen}
        onOpenChange={(open) => {
          if (!open) ui.setLanPairIncomingHidden(true);
        }}
      >
        <DialogContent size="sm" className="connect">
          <DialogClose />
          <div className="lp-connect-body">
            {incomingPair && (
              <motion.div
                className="lp-connect-stack"
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.16 }}
              >
                <span className="lp-connect-icon-circle">
                  <ShieldCheck size={24} />
                </span>
                <DialogTitle>局域网连接确认</DialogTitle>
                <div className="flex items-center justify-center gap-2">
                  <OsTile size="sm" os={incomingPair.client_os} />
                  <b className="text-[14.5px] font-semibold text-[var(--lp-ink)]">
                    {incomingPair.client_name}
                  </b>
                </div>
                <p className="meta lp-mono m-0">
                  证书指纹{" "}
                  {shortSpki(incomingPair.client_spki_sha256) ?? incomingPair.client_spki_sha256}
                </p>

                <div className="verify-sas w-full">
                  <small className="lp-fine">6 位安全核验码（SAS）</small>
                  <b className="lp-mono text-[var(--lp-ink)]">{incomingPair.sas_code}</b>
                  <small className="lp-fine">请核对对方屏幕显示的 6 位数字与此处完全一致</small>
                </div>

                <fieldset
                  className="w-full rounded-[14px] border border-[var(--lp-hairline)] bg-[var(--lp-parchment)] p-3.5 text-left flex flex-col gap-2"
                  data-testid="lan-pair-tool-consent"
                >
                  <div className="between gap-2">
                    <legend className="text-xs font-semibold text-[var(--lp-ink)]">
                      主机工具显式授权（默认全部关闭）
                    </legend>
                    <small className="meta">最小权限</small>
                  </div>
                  <div className="grid grid-cols-2 gap-x-3 gap-y-2">
                    {HOST_TOOL_CONSENT_OPTIONS.map((opt) => (
                      <label
                        key={opt.key}
                        className="flex items-center gap-2 text-xs text-[var(--lp-ink)] cursor-pointer select-none"
                        title={opt.description}
                      >
                        <input
                          type="checkbox"
                          data-testid={`lan-pair-tool-${opt.key}`}
                          aria-label={opt.label}
                          checked={selectedTools[opt.key]}
                          disabled={pairSubmitting}
                          onChange={(e) =>
                            setSelectedTools((prev) =>
                              toggleLanPairToolConsent(prev, opt.key, e.target.checked)
                            )
                          }
                        />
                        <span>{opt.label}</span>
                      </label>
                    ))}
                  </div>
                  <small className="meta">
                    仅勾选的工具会在后续 :48191 总线会话中开放，未勾选将默认拒绝。
                  </small>
                </fieldset>

                {pairError && (
                  <p role="alert" className="lp-connect-error">
                    {pairError}
                  </p>
                )}

                <div className="flex flex-col gap-2.5 w-full pt-1">
                  <Button
                    variant="primary"
                    fullWidth
                    disabled={pairSubmitting}
                    onClick={() => void handleLanPairDecision({ action: "approve_full_control" })}
                  >
                    允许完整控制
                  </Button>
                  <Button
                    variant="secondary"
                    fullWidth
                    disabled={pairSubmitting}
                    onClick={() => void handleLanPairDecision({ action: "approve_view_only" })}
                  >
                    仅允许观看（禁用键鼠输入）
                  </Button>
                  <Button
                    variant="ghost"
                    fullWidth
                    className="!text-[var(--lp-danger)]"
                    disabled={pairSubmitting}
                    onClick={() => void handleLanPairDecision({ action: "reject" })}
                  >
                    拒绝本次请求
                  </Button>
                </div>
              </motion.div>
            )}
          </div>
        </DialogContent>
      </Dialog>

      {/* 3. Real Assist Code Redeem Dialog */}
      <Dialog
        open={Boolean(assistOverlay)}
        onOpenChange={(open) => {
          if (!open) nav.closeOverlay();
        }}
      >
        <DialogContent size="sm" className="connect">
          <DialogClose />
          <div className="lp-connect-body">
            {assistOverlay && (
              <form
                className="lp-connect-stack"
                onSubmit={(e) => void handleAssistOverlaySubmit(e)}
              >
                <span className="lp-connect-icon-circle">
                  <KeyRound size={22} />
                </span>
                <div className="flex flex-col items-center gap-1">
                  <DialogTitle>输入远程协助验证码</DialogTitle>
                  <p className="meta lp-mono break-words m-0">
                    {assistOverlay.device.name} · {assistOverlay.device.deviceCode}
                  </p>
                </div>
                <Input
                  autoFocus
                  value={assistCode}
                  aria-label="6 位临时协助验证码"
                  autoComplete="one-time-code"
                  placeholder="输入对方 6 位临时验证码"
                  className="code-input"
                  onChange={(e) => {
                    setAssistCode(
                      e.target.value
                        .replace(/[^a-z0-9]/gi, "")
                        .toUpperCase()
                        .slice(0, 8)
                    );
                    setAssistError("");
                  }}
                />
                {assistError && (
                  <p role="alert" className="lp-connect-error">
                    {assistError}
                  </p>
                )}
                <div className="flex flex-col gap-2.5 w-full pt-1">
                  <Button
                    variant="primary"
                    fullWidth
                    type="submit"
                    disabled={assistCode.length < 6 || assistSubmitting}
                    loading={assistSubmitting}
                    loadingText="核验中…"
                  >
                    兑换凭据并连接
                  </Button>
                  <Button variant="pearl" pill fullWidth type="button" onClick={nav.closeOverlay}>
                    取消
                  </Button>
                </div>
              </form>
            )}
          </div>
        </DialogContent>
      </Dialog>

      {/* 4. Real LAN Pair QR & 6-Digit Trust Code Dialog */}
      <LanPairModal nav={nav} />
    </>
  );
}
