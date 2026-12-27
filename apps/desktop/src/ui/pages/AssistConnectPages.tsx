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
  Switch,
  useToast,
} from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  Check,
  Circle,
  CircleAlert,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  QrCode,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Star,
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
  CopyButton,
  formatId,
  formatSixDigitCode,
  IconButton,
  isHostControllerOnly,
  OsTile,
  Segment,
  shortSpki,
  Status,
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
            <Check className="done" />
          ) : step === i ? (
            <LoaderCircle className="animate-spin" />
          ) : (
            <Circle />
          )}
          {text}
        </div>
      ))}
    </div>
  );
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

  const handleModeChange = async (label: "临时验证码" | "手动确认") => {
    if (busyConfig) return;
    setBusyConfig(true);
    try {
      await ui.updateAssistConfig(
        identity?.allow_assist ?? true,
        label === "手动确认" ? "manual_only" : "temporary"
      );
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
    <div className="page assist">
      {assistUnavailable && (
        <div
          role="status"
          className="rounded-xl border px-4 py-3 mb-4 meta"
          style={{ borderColor: "var(--line)", background: "var(--paper)" }}
        >
          远程协助服务尚未在当前客户端启用。局域网设备可直接使用「局域网二维码 / 6 位信任码」完成免账号直连配对。
        </div>
      )}

      <div className="assist-panels">
        <section>
          <div className="between">
            <h2>本设备 9 位协助 ID</h2>
            <Status
              online={allowAssist && !assistUnavailable}
              label={
                assistUnavailable
                  ? "未启用"
                  : controllerOnly
                    ? "仅主控"
                    : allowAssist
                      ? "可被协助"
                      : "已暂停"
              }
            />
          </div>

          <div className="id-large mono">
            {selfNineCode || (assistUnavailable ? "— — —" : "获取中…")}
            {selfNineCode && <CopyButton text={selfNineCode} title="复制 9 位协助 ID" />}
          </div>

          <div className="between">
            <span className="meta">验证模式</span>
            <Segment
              items={["临时验证码", "手动确认"] as const}
              value={codeMode === "manual_only" ? "手动确认" : "临时验证码"}
              onChange={(label) => void handleModeChange(label)}
            />
          </div>

          {allowAssist && codeMode === "temporary" ? (
            <div className="flex flex-col gap-3">
              <div className="between">
                <span className="meta">票据默认权限</span>
                <Segment
                  items={["仅观看", "完整控制"] as const}
                  value={ticketScope}
                  onChange={setTicketScope}
                />
              </div>

              {ticket ? (
                <div
                  className="rounded-lg border px-3.5 py-2.5 flex flex-col gap-2"
                  style={{ borderColor: "var(--line)", background: "var(--tint)" }}
                >
                  <div className="between">
                    <b className="mono text-lg tracking-widest">
                      {visible ? ticket.temp_code : "••••••"}
                    </b>
                    <div className="flex items-center gap-1">
                      <IconButton
                        icon={visible ? EyeOff : Eye}
                        title={visible ? "隐藏验证码" : "显示验证码"}
                        onClick={() => setVisible(!visible)}
                      />
                      <CopyButton text={ticket.temp_code} title="复制临时验证码" />
                      <IconButton
                        icon={RefreshCw}
                        title="重新签发验证码"
                        disabled={creatingTicket}
                        onClick={() => void handleCreateTicket()}
                      />
                    </div>
                  </div>
                  <div className="between">
                    <small>
                      {ticket.allowed_permissions.input ? "允许键鼠控制" : "仅观看（最小权限）"} ·{" "}
                      {remainingSecs > 0 ? `${remainingSecs}s 后过期` : "已过期"}
                    </small>
                    <button
                      type="button"
                      className="error text-xs inline-flex items-center gap-1"
                      disabled={revokingTicket}
                      onClick={() => void handleRevokeTicket()}
                    >
                      <ShieldOff size={12} />
                      {revokingTicket ? "撤销中…" : "立即撤销"}
                    </button>
                  </div>
                </div>
              ) : (
                <Button
                  type="button"
                  variant="secondary"
                  disabled={assistUnavailable || creatingTicket}
                  loading={creatingTicket}
                  loadingText="签发中…"
                  onClick={() => void handleCreateTicket()}
                >
                  <KeyRound size={15} />
                  生成临时验证码
                </Button>
              )}
            </div>
          ) : (
            <small className="meta">
              {controllerOnly
                ? "当前设备处于仅主控模式，无法作为被控端接受远程协助。"
                : allowAssist
                  ? "已设为手动确认模式，需在对方发起配对时于本机核验确认。"
                  : "开启下方开关后即可签发带时效、最小权限的远程协助验证码。"}
            </small>
          )}

          <div className="between">
            允许他人远程协助
            <Switch
              checked={allowAssist}
              disabled={assistUnavailable || controllerOnly || busyConfig}
              aria-label="允许他人远程协助"
              onChange={(checked) => void handleToggleAssist(checked)}
            />
          </div>

          <button
            type="button"
            className="link justify-start"
            onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
          >
            <QrCode size={14} />
            局域网设备推荐使用二维码 / 6 位信任码直连配对
          </button>
        </section>

        <form onSubmit={(e) => void handleRedeemSubmit(e)}>
          <h2>远控伙伴设备</h2>
          <Input
            className="partner-input"
            inputMode="numeric"
            aria-label="伙伴 9 位设备 ID"
            placeholder="输入 9 位伙伴设备 ID"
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
          <Input
            className="code-input"
            aria-label="6 位临时协助验证码"
            autoComplete="one-time-code"
            placeholder="输入对方 6 位临时验证码"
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
          {isSelfCode && <small className="error">不能输入本机的协助 ID</small>}
          {redeemError && (
            <p role="alert" className="error text-xs break-words">
              {redeemError}
            </p>
          )}
          <Button
            type="submit"
            variant="primary"
            disabled={!canSubmitRedeem}
            loading={redeeming}
            loadingText="正在核验协助凭据…"
            fullWidth
          >
            兑换凭据并连接
          </Button>
          <button
            type="button"
            className="link"
            onClick={() => ui.openLanPairModal("redeem")}
          >
            改用局域网 IP + 6 位信任码配对
          </button>
        </form>
      </div>

      <div className="between section-line">
        <h2>最近协助记录</h2>
        {nav.recentAssistIds.length > 0 && (
          <button type="button" className="meta" onClick={nav.clearRecentAssist}>
            清除记录
          </button>
        )}
      </div>

      <div className="grouped">
        {nav.recentAssistIds.length === 0 && (
          <p className="empty">暂无最近协助记录，成功连接伙伴后将自动保存在此处</p>
        )}
        {nav.recentAssistIds.map((code) => {
          const digits = code.replace(/\D/g, "");
          const fav = ui.favoritesState.find(
            (f) => f.device_id === digits || f.nine_digit_code?.replace(/\D/g, "") === digits
          );
          const d = nav.target(code);
          return (
            <div className="list-row" key={code}>
              <button
                type="button"
                className="row-main"
                onClick={() => setPartner(code)}
                title="填入设备 ID"
              >
                <OsTile os={d.os} online={d.online} />
                <b className="truncate flex-1">{fav?.remark || fav?.name || d.name}</b>
                <span className="mono">{code}</span>
              </button>
              <button
                type="button"
                className={fav ? "star" : ""}
                title={fav ? "取消收藏" : "收藏伙伴"}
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
              >
                <Star size={16} fill={fav ? "currentColor" : "none"} />
              </button>
              <button type="button" className="link" onClick={() => nav.assist(code)}>
                连接
              </button>
              <IconButton
                icon={X}
                title="移除记录"
                onClick={() => nav.removeRecentAssist(code)}
              />
            </div>
          );
        })}
      </div>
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
      <DialogContent size="md" glass className="sheet">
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

                  <div
                    className="relative w-44 h-44 p-2 rounded-xl border flex items-center justify-center bg-white"
                    style={{ borderColor: "var(--line)" }}
                  >
                    {qrSvg ? (
                      <svg
                        role="img"
                        aria-label="瞬连局域网配对二维码"
                        viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                        className={`w-full h-full transition-opacity ${
                          loadingTicket || remainingSecs === 0 ? "opacity-30" : "opacity-100"
                        }`}
                        fill="#111827"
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
                        className="absolute inset-0 flex items-center justify-center bg-white/85 font-medium"
                        style={{ color: "var(--blue)" }}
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
                        className="inline-flex items-center gap-2 px-4 py-1.5 rounded-lg border mono text-2xl tracking-widest"
                        style={{ borderColor: "var(--line)", background: "var(--tint)" }}
                        title="点击复制 6 位信任码"
                      >
                        <span>{formatSixDigitCode(ticket.code)}</span>
                        <Copy size={15} />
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
        <DialogContent size="sm" glass className="sheet connect">
          {conn && connTargetUi && (
            <motion.div
              className="form"
              key={isFailed ? "failed" : "connecting"}
              initial={{ opacity: 0, y: 7 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ type: "spring", stiffness: 400, damping: 29 }}
            >
              {isFailed ? (
                <CircleAlert className="error" />
              ) : (
                <OsTile size="lg" os={connTargetRaw?.os ?? connTargetUi.os} />
              )}

              <DialogTitle>
                {isFailed
                  ? "连接失败"
                  : conn.viewOnly
                    ? "正在建立连接 · 仅观看"
                    : "正在建立原生远程连接"}
              </DialogTitle>

              <p className="meta break-words">
                {connTargetUi.name}　·　{connTargetUi.ip !== "—" ? connTargetUi.ip : connTargetUi.deviceCode}
              </p>

              <div className="flex flex-wrap justify-center gap-1.5">
                <Badge variant="secondary">{conn.viewOnly ? "仅观看" : "完整控制"}</Badge>
                {conn.virtualDisplay && <Badge variant="info">虚拟屏</Badge>}
                <Badge variant="secondary">
                  {isTauriRuntime() ? "原生 GPU 窗口" : "浏览器预览"}
                </Badge>
              </div>

              {!isFailed ? (
                <>
                  <ProgressSteps step={connStep} />
                  {conn.message && <p className="meta break-words">{conn.message}</p>}
                  {!isTauriRuntime() && conn.stage === "streaming" && (
                    <div className="flex flex-col gap-2">
                      <small className="meta">
                        当前为纯浏览器预览模式，不会收到原生 GPU 首帧回执；桌面客户端运行态将在收到
                        first_frame_presented 后自动关闭此弹窗。
                      </small>
                      <Button
                        variant="primary"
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
                <>
                  <p role="alert" className="error break-words text-left">
                    {conn.error || conn.message || "无法建立远程连接，请检查网络与主机运行态。"}
                  </p>
                  <div className="flex gap-2 justify-center">
                    <Button
                      variant="primary"
                      onClick={() => void ui.retryLastConnection()}
                    >
                      重试连接
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={async () => {
                        const ok = await copyTextToClipboard(conn.error || conn.message);
                        showToast(ok ? "已复制错误诊断信息" : "复制失败", {
                          type: ok ? "success" : "error",
                        });
                      }}
                    >
                      复制诊断
                    </Button>
                  </div>
                </>
              )}

              <Button
                variant="secondary"
                disabled={cancellingConn}
                loading={cancellingConn}
                loadingText="正在取消…"
                onClick={() => void handleCancelConnection()}
              >
                {isFailed ? "关闭" : "取消连接"}
              </Button>
            </motion.div>
          )}
        </DialogContent>
      </Dialog>

      {/* 2. Real Incoming LAN Pair SAS Approval Dialog */}
      <Dialog
        open={incomingOpen}
        onOpenChange={(open) => {
          if (!open) ui.setLanPairIncomingHidden(true);
        }}
      >
        <DialogContent size="sm" glass className="sheet connect">
          {incomingPair && (
            <motion.div
              className="form"
              initial={{ opacity: 0, y: 7 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ type: "spring", stiffness: 400, damping: 29 }}
            >
              <ShieldCheck />
              <DialogTitle>局域网连接确认</DialogTitle>
              <div className="flex items-center justify-center gap-2">
                <OsTile size="sm" os={incomingPair.client_os} />
                <b>{incomingPair.client_name}</b>
              </div>
              <p className="meta mono">
                证书指纹 {shortSpki(incomingPair.client_spki_sha256) ?? incomingPair.client_spki_sha256}
              </p>

              <div className="verify-sas">
                <small>6 位安全核验码（SAS）</small>
                <b className="mono">{incomingPair.sas_code}</b>
                <small>请核对对方屏幕显示的 6 位数字与此处完全一致</small>
              </div>

              <fieldset
                className="w-full rounded-xl border p-3 text-left flex flex-col gap-2"
                style={{ borderColor: "var(--line)", background: "var(--tint)" }}
                data-testid="lan-pair-tool-consent"
              >
                <div className="between gap-2">
                  <legend className="text-xs font-medium">主机工具显式授权（默认全部关闭）</legend>
                  <small className="meta">最小权限</small>
                </div>
                <div className="grid grid-cols-2 gap-x-3 gap-y-2">
                  {HOST_TOOL_CONSENT_OPTIONS.map((opt) => (
                    <label
                      key={opt.key}
                      className="flex items-center gap-2 text-xs cursor-pointer select-none"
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
                <p role="alert" className="error break-words">
                  {pairError}
                </p>
              )}

              <Button
                variant="primary"
                disabled={pairSubmitting}
                onClick={() => void handleLanPairDecision({ action: "approve_full_control" })}
              >
                允许完整控制
              </Button>
              <Button
                variant="secondary"
                disabled={pairSubmitting}
                onClick={() => void handleLanPairDecision({ action: "approve_view_only" })}
              >
                仅允许观看（禁用键鼠输入）
              </Button>
              <button
                type="button"
                className="error"
                disabled={pairSubmitting}
                onClick={() => void handleLanPairDecision({ action: "reject" })}
              >
                拒绝本次请求
              </button>
            </motion.div>
          )}
        </DialogContent>
      </Dialog>

      {/* 3. Real Assist Code Redeem Dialog */}
      <Dialog
        open={Boolean(assistOverlay)}
        onOpenChange={(open) => {
          if (!open) nav.closeOverlay();
        }}
      >
        <DialogContent size="sm" glass className="sheet connect">
          {assistOverlay && (
            <form className="form" onSubmit={(e) => void handleAssistOverlaySubmit(e)}>
              <KeyRound />
              <DialogTitle>输入远程协助验证码</DialogTitle>
              <p className="meta break-words">
                {assistOverlay.device.name}　·　{assistOverlay.device.deviceCode}
              </p>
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
                <p role="alert" className="error break-words">
                  {assistError}
                </p>
              )}
              <Button
                variant="primary"
                type="submit"
                disabled={assistCode.length < 6 || assistSubmitting}
                loading={assistSubmitting}
                loadingText="核验中…"
              >
                兑换凭据并连接
              </Button>
              <Button variant="secondary" type="button" onClick={nav.closeOverlay}>
                取消
              </Button>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* 4. Real LAN Pair QR & 6-Digit Trust Code Dialog */}
      <LanPairModal nav={nav} />
    </>
  );
}
