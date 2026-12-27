import { useEffect, useState } from "react";
import {
  Button,
  CircularProgress,
  Dialog,
  DialogContent,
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
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  RefreshCw,
  ShieldCheck,
  Star,
  X,
} from "lucide-react";
import { CopyButton, formatId, IconButton, OsTile, Status } from "../OsIcon";
import type { AppNavActions } from "../types";

export const PARTNER_CODE = "K7M9P2";

export function StartAssistPage({ nav }: { nav: AppNavActions }) {
  const { prefs: p } = nav;
  const local = nav.devices.find((d) => d.isLocal)!;
  const [partner, setPartner] = useState("");
  const [visible, setVisible] = useState(false);
  const { showToast } = useToast();
  const enabled = p.allowRemote && p.allowAssist;
  const code = p.verification === "固定验证码" ? p.customCode : p.code;
  const valid =
    partner.length === 11 && partner !== local.deviceCode && nav.target(partner).category === "computer";
  function refresh() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    nav.configure({
      code: Array.from(crypto.getRandomValues(new Uint8Array(6)), (n) => chars[n % chars.length]).join(
        "",
      ),
    });
    showToast("临时验证码已更新", { type: "success" });
  }
  return (
    <div className="page assist">
      <div className="assist-panels">
        <section>
          <div className="between">
            <h2>本设备 ID</h2>
            <Status online={enabled} label={enabled ? "可被协助" : "已暂停"} />
          </div>
          <div className="id-large mono">
            {local.deviceCode}
            <CopyButton text={local.deviceCode} />
          </div>
          <div className="between verify">
            <button className="meta" onClick={() => nav.navigate({ kind: "settings", tab: "security" })}>
              {p.verification}
            </button>
            {enabled && p.verification !== "手动确认" ? (
              <div className="flex items-center">
                <b className="mono">{visible ? code : "••••••"}</b>
                <IconButton
                  icon={visible ? EyeOff : Eye}
                  title={visible ? "隐藏验证码" : "显示验证码"}
                  onClick={() => setVisible(!visible)}
                />
                {p.verification === "临时验证码" && (
                  <IconButton icon={RefreshCw} title="刷新验证码" onClick={refresh} />
                )}
              </div>
            ) : (
              <small>{enabled ? "由本机批准" : "已停用"}</small>
            )}
          </div>
          <div className="between">
            允许他人远程协助
            <Switch
              checked={enabled}
              aria-label="允许他人远程协助"
              onChange={(v) => nav.configure({ allowAssist: v, ...(v ? { allowRemote: true } : {}) })}
            />
          </div>
        </section>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) nav.assist(partner);
          }}
        >
          <h2>远控伙伴设备</h2>
          <Input
            className="partner-input"
            inputMode="numeric"
            aria-label="伙伴设备 ID"
            placeholder="输入 9 位设备 ID"
            value={partner}
            onChange={(e) => setPartner(formatId(e.target.value))}
            onPaste={(e) => {
              if (p.detect) {
                const match = e.clipboardData.getData("text").match(/\d{3} ?\d{3} ?\d{3}/);
                if (match) {
                  e.preventDefault();
                  setPartner(formatId(match[0]));
                }
              }
            }}
          />
          {partner.length === 11 && !valid && <small className="error">请选择另一台电脑</small>}
          <Button type="submit" variant="primary" disabled={!valid} fullWidth>
            连接
          </Button>
          <button
            type="button"
            className="link"
            disabled={!valid}
            onClick={() => nav.assist(partner, true)}
          >
            无验证码请求
          </button>
        </form>
      </div>
      <div className="between section-line">
        <h2>最近连接</h2>
        {!!nav.recentAssistIds.length && (
          <button className="meta" onClick={nav.clearRecentAssist}>
            清除记录
          </button>
        )}
      </div>
      <div className="grouped">
        {!nav.recentAssistIds.length && <p className="empty">暂无最近连接</p>}
        {nav.recentAssistIds.map((code) => {
          const d = nav.target(code);
          const fav = nav.favorites.find((f) => f.deviceCode === code);
          return (
            <div className="list-row" key={code}>
              <button className="row-main" onClick={() => setPartner(code)} title="填入设备 ID">
                <OsTile os={d.os} online={d.online} />
                <b className="truncate flex-1">{d.name}</b>
                <span className="mono">{code}</span>
                <Status online={d.online} />
              </button>
              <button
                className={fav ? "star" : ""}
                title={fav ? "取消收藏" : "收藏设备"}
                onClick={() =>
                  fav
                    ? nav.removeFavorite(fav.id)
                    : nav.addFavorite({ deviceCode: code, note: d.name, os: d.os, online: d.online })
                }
              >
                <Star size={16} fill={fav ? "currentColor" : "none"} />
              </button>
              <button className="link" onClick={() => nav.assist(code)}>
                连接
              </button>
              <IconButton icon={X} title="移除记录" onClick={() => nav.removeRecentAssist(code)} />
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function ProgressSteps({ step }: { step: number }) {
  return (
    <div className="steps" aria-live="polite">
      {["已找到设备", "建立加密通道", "协商画面参数"].map((text, i) => (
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

export function ConnectionOverlays({ nav }: { nav: AppNavActions }) {
  const o = nav.overlay;
  const [step, setStep] = useState(0);
  const [seconds, setSeconds] = useState(60);
  const [value, setValue] = useState("");
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!o) return;
    setValue("");
    setError(false);
    setStep(0);
    setSeconds(60);
    if (o.kind === "connecting") {
      const timers = [360, 910, 1500].map((ms, i) => window.setTimeout(() => setStep(i + 1), ms));
      timers.push(window.setTimeout(() => nav.connected(o.device, o.viewOnly), 1820));
      return () => timers.forEach((t) => window.clearTimeout(t));
    }
    if (o.kind === "waiting-approval") {
      const timer = window.setInterval(() => setSeconds((s) => Math.max(0, s - 1)), 1000);
      const timeout = window.setTimeout(
        () => nav.openOverlay({ kind: "failed", device: o.device, timeout: true }),
        60000,
      );
      return () => {
        window.clearInterval(timer);
        window.clearTimeout(timeout);
      };
    }
  }, [o, nav.connected, nav.openOverlay]);
  const close = nav.closeOverlay;
  return (
    <Dialog
      open={!!o}
      onOpenChange={(v) => {
        if (!v) close();
      }}
    >
      <DialogContent size="sm" glass className="sheet connect">
        {o && (
          <motion.div
            className="form"
            key={o.kind}
            initial={{ opacity: 0, y: 7 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ type: "spring", stiffness: 400, damping: 29 }}
          >
            {o.kind === "incoming-request" ? (
              <ShieldCheck />
            ) : o.kind === "failed" ? (
              <CircleAlert className="error" />
            ) : o.kind === "enter-code" ? (
              <KeyRound />
            ) : (
              <OsTile size="lg" os={o.device.os} />
            )}
            <DialogTitle>
              {
                {
                  connecting: o.kind === "connecting" && o.viewOnly ? "正在连接 · 仅观看" : "正在连接",
                  failed: "连接失败",
                  "enter-code": "输入设备验证码",
                  "waiting-approval": "等待对方同意",
                  "incoming-request": "请求连接本机",
                }[o.kind]
              }
            </DialogTitle>
            <p className="meta break-words">
              {o.device.name}　·　{o.device.deviceCode}
            </p>
            {o.kind === "connecting" && <ProgressSteps step={step} />}
            {o.kind === "waiting-approval" && (
              <>
                <div className="countdown">
                  <CircularProgress value={seconds} max={60} size={74} strokeWidth={4} />
                  <b>{seconds}s</b>
                </div>
                <button className="link" onClick={() => nav.assist(o.device.deviceCode)}>
                  改用验证码连接
                </button>
              </>
            )}
            {o.kind === "enter-code" && (
              <form
                className="form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (value !== PARTNER_CODE) {
                    setError(true);
                    setValue("");
                    return;
                  }
                  nav.startConnectDevice(o.device);
                }}
              >
                <Input
                  autoFocus
                  value={value}
                  aria-label="6 位验证码"
                  autoComplete="one-time-code"
                  placeholder="6 位验证码"
                  className="code-input"
                  onChange={(e) => {
                    setValue(
                      e.target.value
                        .replace(/[^a-z0-9]/gi, "")
                        .toUpperCase()
                        .slice(0, 6),
                    );
                    setError(false);
                  }}
                />
                {error && (
                  <p role="alert" className="error">
                    验证码不正确，请重试
                  </p>
                )}
                <Button variant="primary" type="submit" disabled={value.length !== 6}>
                  连接
                </Button>
                <button
                  type="button"
                  className="link"
                  onClick={() => nav.assist(o.device.deviceCode, true)}
                >
                  无验证码请求
                </button>
              </form>
            )}
            {o.kind === "failed" && (
              <>
                <p>
                  {o.timeout
                    ? "对方未在 60 秒内确认，请稍后重试。"
                    : "设备已离线，请确认对方已开机并联网。"}
                </p>
                <Button
                  variant="primary"
                  onClick={() =>
                    o.timeout
                      ? nav.assist(o.device.deviceCode, true)
                      : nav.startConnectDevice(o.device, { viewOnly: o.viewOnly })
                  }
                >
                  重试
                </Button>
              </>
            )}
            {o.kind === "incoming-request" ? (
              <>
                <div className="verify-sas">
                  <small>安全核验码</small>
                  <b className="mono">{o.sasCode}</b>
                </div>
                <Button
                  variant="primary"
                  onClick={() => {
                    nav.setIncoming("control");
                    close();
                  }}
                >
                  允许完整控制
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => {
                    nav.setIncoming("watch");
                    close();
                  }}
                >
                  仅允许观看
                </Button>
                <button
                  className="error"
                  onClick={() => {
                    nav.setIncoming(null);
                    close();
                  }}
                >
                  拒绝请求
                </button>
              </>
            ) : (
              <Button variant="secondary" onClick={close}>
                取消
              </Button>
            )}
          </motion.div>
        )}
      </DialogContent>
    </Dialog>
  );
}
