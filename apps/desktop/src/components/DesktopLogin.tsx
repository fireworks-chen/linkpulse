import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import { encode as encodeQr } from "uqr";
import {
  createQrLogin,
  isTauriRuntime,
  loginAccount,
  pollQrLogin,
  registerAccount,
} from "../lib/tauriBridge";
import type { AuthResponse, QrSessionCreateResponse, QrSessionState } from "../types";
import { BrandMark } from "./BrandMark";
import { TrafficLights } from "./TrafficLights";

interface DesktopLoginProps {
  serverUrl: string;
  onSaveServerUrl: (url: string) => Promise<void>;
  onLoginSuccess: (auth?: AuthResponse) => void;
  onBackToDevices?: () => void;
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

export function DesktopLogin({
  serverUrl,
  onSaveServerUrl,
  onLoginSuccess,
  onBackToDevices,
}: DesktopLoginProps) {
  const [mode, setMode] = useState<"account" | "qr">("account");
  const [authAction, setAuthAction] = useState<"login" | "register">("login");
  const [account, setAccount] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState<string>("");
  const [noticeTone, setNoticeTone] = useState<"info" | "error">("info");

  const [serverPanelOpen, setServerPanelOpen] = useState(false);
  const [serverDraft, setServerDraft] = useState(serverUrl);

  const [qrSession, setQrSession] = useState<QrSessionCreateResponse | null>(null);
  const [qrStatus, setQrStatus] = useState<QrSessionState>("pending");
  const [qrLoading, setQrLoading] = useState(false);

  const onLoginSuccessRef = useRef(onLoginSuccess);
  const qrLoadSeqRef = useRef(0);
  const accountTabRef = useRef<HTMLButtonElement>(null);
  const qrTabRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    onLoginSuccessRef.current = onLoginSuccess;
  }, [onLoginSuccess]);

  useEffect(() => {
    setServerDraft(serverUrl);
  }, [serverUrl]);

  useEffect(() => {
    return () => {
      qrLoadSeqRef.current += 1;
    };
  }, []);

  const loadQrSession = useCallback(async () => {
    const seq = ++qrLoadSeqRef.current;
    setQrLoading(true);
    setNotice("");
    try {
      const created = await createQrLogin();
      if (seq !== qrLoadSeqRef.current) return;
      setQrSession(created);
      setQrStatus("pending");
    } catch (err) {
      if (seq !== qrLoadSeqRef.current) return;
      setQrSession(null);
      setNoticeTone("error");
      setNotice(
        err instanceof Error ? err.message : "无法获取扫码会话，请检查控制服务器地址"
      );
    } finally {
      if (seq === qrLoadSeqRef.current) {
        setQrLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (mode !== "qr") {
      qrLoadSeqRef.current += 1;
      return;
    }
    void loadQrSession();
  }, [mode, serverUrl, loadQrSession]);

  const activeQrId = qrSession?.qr_id ?? null;

  useEffect(() => {
    if (mode !== "qr" || !activeQrId || qrStatus !== "pending") return;

    let cancelled = false;
    let inFlight = false;
    const timer = window.setInterval(async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const res = await pollQrLogin(activeQrId);
        if (cancelled) return;
        setQrStatus(res.status);
        if (res.status === "confirmed" && res.auth) {
          window.clearInterval(timer);
          onLoginSuccessRef.current(res.auth);
        } else if (res.status === "expired") {
          window.clearInterval(timer);
          setNoticeTone("info");
          setNotice("二维码已过期，点击二维码重新生成");
        }
      } catch {
        // Keep polling quietly on transient network hiccups.
      } finally {
        inFlight = false;
      }
    }, 2000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [mode, activeQrId, qrStatus]);

  const qrSvg = useMemo(() => {
    const payload = qrSession?.qr_payload ?? "linkpulse://qr-login/preview";
    return buildQrSvgPath(payload);
  }, [qrSession]);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!account.trim() || !password) {
      setNoticeTone("error");
      setNotice("请输入手机号或邮箱以及登录密码");
      return;
    }
    if (authAction === "register" && password.length < 6) {
      setNoticeTone("error");
      setNotice("注册密码长度至少需要 6 位");
      return;
    }

    setSubmitting(true);
    setNotice("");
    try {
      const auth =
        authAction === "register"
          ? await registerAccount(account.trim(), password, displayName.trim() || undefined)
          : await loginAccount(account.trim(), password);
      onLoginSuccess(auth);
    } catch (err) {
      setNoticeTone("error");
      setNotice(err instanceof Error ? err.message : "登录失败，请检查账号或服务器状态");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveServer = async () => {
    const trimmed = serverDraft.trim();
    if (!trimmed) return;
    try {
      await onSaveServerUrl(trimmed);
      setServerPanelOpen(false);
      setNoticeTone("info");
      setNotice(`已切换控制服务器：${trimmed}`);
    } catch (err) {
      setNoticeTone("error");
      setNotice(err instanceof Error ? err.message : "服务器地址无效");
    }
  };

  const handleModeTabKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
      event.preventDefault();
      const next = mode === "account" ? "qr" : "account";
      setMode(next);
      setNotice("");
      (next === "account" ? accountTabRef : qrTabRef).current?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      setMode("account");
      setNotice("");
      accountTabRef.current?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      setMode("qr");
      setNotice("");
      qrTabRef.current?.focus();
    }
  };

  return (
    <main className="min-h-screen w-full bg-background flex items-center justify-center p-6">
      <div className="stagger-1 w-[400px] bg-surface rounded-md border border-outline-variant shadow-sm overflow-hidden">
        {/* Window Top Bar */}
        <div
          data-tauri-drag-region
          className="px-4 py-3 border-b border-outline-variant bg-background/60 flex items-center justify-between select-none"
        >
          <TrafficLights />
          <BrandMark />
          <div className="w-10 flex justify-end">
            <button
              type="button"
              aria-label="配置控制服务器"
              aria-expanded={serverPanelOpen}
              onClick={() => setServerPanelOpen((prev) => !prev)}
              title={`控制服务器：${serverUrl}`}
              className="inline-flex items-center justify-center w-6 h-6 rounded text-on-surface-variant hover:bg-surface-container-high/70 hover:text-on-surface transition-colors duration-state-change"
            >
              <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                dns
              </span>
            </button>
          </div>
        </div>

        {/* Optional Control Server Config Bar */}
        {serverPanelOpen && (
          <div className="px-6 py-3 border-b border-outline-variant bg-background/50 flex flex-col gap-2">
            <label
              htmlFor="login-server-url"
              className="font-label text-label-sm text-on-surface-variant"
            >
              控制服务器地址
            </label>
            <div className="flex items-center gap-2">
              <input
                id="login-server-url"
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
                onClick={() => void handleSaveServer()}
                className="px-3 py-1.5 rounded bg-primary text-on-primary font-label text-label-sm hover:opacity-90 active:scale-[0.98] transition-all duration-state-change"
              >
                保存
              </button>
            </div>
          </div>
        )}

        <div className="p-6 flex flex-col gap-5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex flex-col gap-1">
              <h1 className="font-headline text-headline-lg text-on-surface">
                {authAction === "register" && mode === "account" ? "注册瞬连账号" : "登录瞬连"}
              </h1>
              <p className="font-body text-body-sm text-on-surface-variant">
                可选登录，用于跨网设备同步与同账号安全鉴权
              </p>
            </div>
            {onBackToDevices && (
              <button
                type="button"
                onClick={onBackToDevices}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-outline-variant bg-background/60 font-label text-label-sm text-on-surface-variant hover:text-on-surface hover:bg-surface-container-low transition-colors duration-state-change shrink-0"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  arrow_back
                </span>
                <span>返回局域网</span>
              </button>
            )}
          </div>

          {/* Segmented Switch: 账号登录 / 扫码登录 */}
          <div
            className="relative grid grid-cols-2 p-0.5 rounded bg-surface-container-low border border-outline-variant"
            role="tablist"
            aria-label="登录方式"
            onKeyDown={handleModeTabKeyDown}
          >
            <div
              className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[calc(50%-2px)] rounded-sm bg-surface shadow-sm"
              style={{ transform: mode === "account" ? "translateX(0%)" : "translateX(100%)" }}
              aria-hidden="true"
            />
            <button
              ref={accountTabRef}
              id="tab-account"
              type="button"
              role="tab"
              aria-selected={mode === "account"}
              aria-controls="panel-account"
              tabIndex={mode === "account" ? 0 : -1}
              onClick={() => {
                setMode("account");
                setNotice("");
              }}
              className={`relative z-10 py-1.5 text-center font-label text-label-md transition-colors duration-state-change ${
                mode === "account" ? "text-on-surface" : "text-on-surface-variant"
              }`}
            >
              账号登录
            </button>
            <button
              ref={qrTabRef}
              id="tab-qr"
              type="button"
              role="tab"
              aria-selected={mode === "qr"}
              aria-controls="panel-qr"
              tabIndex={mode === "qr" ? 0 : -1}
              onClick={() => {
                setMode("qr");
                setNotice("");
              }}
              className={`relative z-10 py-1.5 text-center font-label text-label-md transition-colors duration-state-change ${
                mode === "qr" ? "text-on-surface" : "text-on-surface-variant"
              }`}
            >
              扫码登录
            </button>
          </div>

          {/* Account Login / Register Panel */}
          <form
            id="panel-account"
            role="tabpanel"
            aria-labelledby="tab-account"
            hidden={mode !== "account"}
            onSubmit={(e) => void handleSubmit(e)}
            className="flex flex-col gap-4"
          >
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="login-account"
                className="font-label text-label-md text-on-surface"
              >
                手机号或邮箱
              </label>
              <input
                id="login-account"
                name="username"
                type="text"
                value={account}
                onChange={(e) => setAccount(e.target.value)}
                placeholder="请输入手机号或邮箱"
                autoComplete="username"
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                enterKeyHint="next"
                required
                className="w-full px-3 py-2 rounded bg-surface border border-outline-variant font-body text-body-md text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none transition-colors duration-state-change ease-state-change"
              />
            </div>

            {authAction === "register" && (
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="register-display-name"
                  className="font-label text-label-md text-on-surface"
                >
                  昵称（选填）
                </label>
                <input
                  id="register-display-name"
                  name="display-name"
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="用于在设备列表中显示"
                  autoComplete="name"
                  enterKeyHint="next"
                  className="w-full px-3 py-2 rounded bg-surface border border-outline-variant font-body text-body-md text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none transition-colors duration-state-change ease-state-change"
                />
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="login-password"
                className="font-label text-label-md text-on-surface"
              >
                密码
              </label>
              <div className="relative flex items-center">
                <span
                  className="material-symbols-outlined text-[18px] text-on-surface-variant absolute left-3 pointer-events-none"
                  aria-hidden="true"
                >
                  lock
                </span>
                <input
                  id="login-password"
                  name={authAction === "register" ? "new-password" : "password"}
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={authAction === "register" ? "请设置至少 6 位密码" : "请输入登录密码"}
                  autoComplete={authAction === "register" ? "new-password" : "current-password"}
                  minLength={authAction === "register" ? 6 : undefined}
                  enterKeyHint="done"
                  required
                  className="w-full pl-9 pr-9 py-2 rounded bg-surface border border-outline-variant font-body text-body-md text-on-surface placeholder:text-on-surface-variant/60 focus:border-primary focus:ring-1 focus:ring-primary/30 focus:outline-none transition-colors duration-state-change ease-state-change"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                  aria-pressed={showPassword}
                  className="absolute right-2.5 text-on-surface-variant hover:text-on-surface inline-flex items-center justify-center min-w-[24px] min-h-[24px]"
                >
                  <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                    {showPassword ? "visibility_off" : "visibility"}
                  </span>
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-1 w-full inline-flex items-center justify-center px-4 py-2 rounded bg-primary text-on-primary hover:opacity-90 active:scale-[0.98] disabled:opacity-60 transition-all duration-state-change ease-state-change"
            >
              <span className="font-label text-label-md">
                {submitting
                  ? authAction === "register"
                    ? "注册中…"
                    : "登录中…"
                  : authAction === "register"
                    ? "注册并登录"
                    : "登录"}
              </span>
            </button>

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => {
                  setNoticeTone("info");
                  setNotice("自建 Control Server 请联系管理员或通过服务端重置密码");
                }}
                className="font-body text-body-sm text-on-surface-variant hover:text-primary transition-colors duration-state-change"
              >
                忘记密码
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthAction((prev) => (prev === "login" ? "register" : "login"));
                  setNotice("");
                }}
                className="font-body text-body-sm text-primary hover:opacity-80 transition-opacity duration-state-change"
              >
                {authAction === "login" ? "注册账号" : "返回登录"}
              </button>
            </div>
          </form>

          {/* QR Code Panel */}
          <div
            id="panel-qr"
            role="tabpanel"
            aria-labelledby="tab-qr"
            hidden={mode !== "qr"}
            className="flex flex-col items-center gap-3 py-3"
          >
            <button
              type="button"
              onClick={() => {
                if (!isTauriRuntime() && !qrSession) {
                  onLoginSuccess();
                } else {
                  void loadQrSession();
                }
              }}
              title={qrStatus === "expired" ? "点击刷新二维码" : "点击刷新登录二维码"}
              className="relative w-36 h-36 p-2.5 rounded-md border border-outline-variant bg-surface hover:border-primary/50 transition-colors duration-state-change flex items-center justify-center overflow-hidden"
            >
              <svg
                role="img"
                aria-label="瞬连扫码登录二维码"
                viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                className={`w-full h-full text-on-surface transition-opacity duration-state-change ${
                  qrLoading || qrStatus === "expired" ? "opacity-35" : "opacity-100"
                }`}
                fill="currentColor"
                shapeRendering="crispEdges"
              >
                <path d={qrSvg.path} />
              </svg>
              {qrStatus === "expired" && (
                <span className="absolute inset-0 flex items-center justify-center font-label text-label-sm text-primary bg-surface/80">
                  点击刷新
                </span>
              )}
            </button>
            <p className="font-body text-body-sm text-on-surface-variant text-center">
              {qrLoading
                ? "正在生成登录二维码…"
                : qrSession
                  ? "打开手机端瞬连，扫一扫登录"
                  : "连接控制服务器以生成二维码"}
            </p>
          </div>

          <p
            role="status"
            aria-live="polite"
            className={`font-body text-body-sm text-center min-h-[18px] ${
              noticeTone === "error" ? "text-error" : "text-primary"
            } ${notice ? "opacity-100" : "opacity-0 select-none"} transition-opacity duration-state-change`}
          >
            {notice || " "}
          </p>
        </div>
      </div>
    </main>
  );
}
