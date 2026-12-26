import { useState, type FormEvent } from "react";
import { BrandMark } from "./BrandMark";
import { TrafficLights } from "./TrafficLights";

interface DesktopLoginProps {
  onLoginSuccess: () => void;
}

export function DesktopLogin({ onLoginSuccess }: DesktopLoginProps) {
  const [mode, setMode] = useState<"account" | "qr">("account");
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [notice, setNotice] = useState<string>("");

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!account.trim() || !password) {
      setNotice("请输入手机号或邮箱以及登录密码");
      return;
    }
    setNotice("");
    onLoginSuccess();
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
          <div className="w-10" aria-hidden="true" />
        </div>

        <div className="p-6 flex flex-col gap-5">
          <div className="flex flex-col gap-1">
            <h1 className="font-headline text-headline-lg text-on-surface">登录瞬连</h1>
            <p className="font-body text-body-sm text-on-surface-variant">连接你的个人电脑</p>
          </div>

          {/* Segmented Switch: 账号登录 / 扫码登录 */}
          <div
            className="relative grid grid-cols-2 p-0.5 rounded bg-surface-container-low border border-outline-variant"
            role="tablist"
            aria-label="登录方式"
          >
            <div
              className="seg-thumb absolute top-0.5 bottom-0.5 left-0.5 w-[calc(50%-2px)] rounded-sm bg-surface shadow-sm"
              style={{ transform: mode === "account" ? "translateX(0%)" : "translateX(100%)" }}
              aria-hidden="true"
            />
            <button
              id="tab-account"
              type="button"
              role="tab"
              aria-selected={mode === "account"}
              aria-controls="panel-account"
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
              id="tab-qr"
              type="button"
              role="tab"
              aria-selected={mode === "qr"}
              aria-controls="panel-qr"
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

          {/* Account Login Panel */}
          <form
            id="panel-account"
            role="tabpanel"
            aria-labelledby="tab-account"
            hidden={mode !== "account"}
            onSubmit={handleSubmit}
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
                  name="password"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="请输入登录密码"
                  autoComplete="current-password"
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
              className="mt-1 w-full inline-flex items-center justify-center px-4 py-2 rounded bg-primary text-on-primary hover:opacity-90 active:scale-[0.98] transition-all duration-state-change ease-state-change"
            >
              <span className="font-label text-label-md">登录</span>
            </button>

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => setNotice("Phase 1 将接入 Control Server 找回密码流程")}
                className="font-body text-body-sm text-on-surface-variant hover:text-primary transition-colors duration-state-change"
              >
                忘记密码
              </button>
              <button
                type="button"
                onClick={() => setNotice("Phase 1 将接入 Control Server 个人账号注册")}
                className="font-body text-body-sm text-primary hover:opacity-80 transition-opacity duration-state-change"
              >
                注册账号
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
              onClick={onLoginSuccess}
              title="点击模拟手机扫码登录"
              className="w-36 h-36 p-2.5 rounded-md border border-outline-variant bg-surface hover:border-primary/50 transition-colors duration-state-change flex items-center justify-center"
            >
              <svg
                role="img"
                aria-label="登录二维码（Phase 0 点击可快速进入主界面）"
                viewBox="0 0 100 100"
                className="w-full h-full text-on-surface"
                fill="currentColor"
              >
                <path d="M5 5h28v28H5V5zm6 6v16h16V11H11zm6 6h4v4h-4v-4zM67 5h28v28H67V5zm6 6v16h16V11H73zm6 6h4v4h-4v-4zM5 67h28v28H5V67zm6 6v16h16V73H11zm6 6h4v4h-4v-4z" />
                <path d="M40 7h6v6h-6V7zm12 0h6v12h-6V7zm-12 12h6v6h-6v-6zm6 12h6v6h-6v-6zm12 0h6v6h-6v-6zM7 40h6v6H7v-6zm12 0h12v6H19v-6zm18 0h6v12h-6V40zm12 0h6v6h-6v-6zm12 0h12v6H61v-6zm18 0h12v6H79v-6zM13 52h6v6h-6v-6zm12 0h6v6h-6v-6zm24 0h12v6H49v-6zm18 0h6v12h-6V52zm12 0h12v6H79v-6zM40 64h6v12h-6V64zm12 6h6v6h-6v-6zm12 0h12v6H64v-6zm18 0h6v12h-6V70zM40 82h12v6H40v-6zm18 0h6v12h-6V82zm12 6h12v6H70v-6zm18 0h6v6h-6v-6z" />
              </svg>
            </button>
            <p className="font-body text-body-sm text-on-surface-variant text-center">
              打开手机端瞬连，扫一扫登录
            </p>
          </div>

          <p
            role="status"
            aria-live="polite"
            className={`font-body text-body-sm text-primary text-center min-h-[18px] ${
              notice ? "opacity-100" : "opacity-0 select-none"
            } transition-opacity duration-state-change`}
          >
            {notice || " "}
          </p>
        </div>
      </div>
    </main>
  );
}
