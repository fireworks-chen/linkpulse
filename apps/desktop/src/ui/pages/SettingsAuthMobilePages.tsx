import { useMemo, useState, type ReactNode } from "react";
import { Button, Input, Select, Switch } from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import { Keyboard, Monitor, Network, Pencil, Plus, RefreshCw, RotateCcw, Shield, X } from "lucide-react";
import { encode as encodeQr } from "uqr";
import { IconButton, Mark, Segment, Sheet } from "../OsIcon";
import { DEFAULT_SHORTCUTS } from "../mockData";
import type { AppNavActions, MockShortcutItem, Preferences, SettingsTab } from "../types";

const tabs = [
  ["general", "常规", Monitor],
  ["security", "安全", Shield],
  ["keyboard", "键盘", Keyboard],
  ["network", "网络", Network],
] as const;
function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="between">
      <span>{label}</span>
      {children}
    </div>
  );
}
function KeySettings({ nav }: { nav: AppNavActions }) {
  const { prefs: p, configure } = nav;
  const [draft, setDraft] = useState<MockShortcutItem>();
  const [error, setError] = useState("");
  const edit = (item: MockShortcutItem) => {
    setDraft(item);
    setError("");
  };
  function keys(s: MockShortcutItem, local = false) {
    return (
      <Row key={s.id} label={s.label}>
        <div className="flex gap-1 items-center">
          {s.keys.map((key) => (
            <kbd key={key}>{key}</kbd>
          ))}
          {!s.keys.length && <small>未设置</small>}
          {local ? (
            <IconButton
              icon={X}
              title="删除"
              onClick={() => configure({ localKeys: p.localKeys.filter((x) => x !== s) })}
            />
          ) : (
            <IconButton icon={Pencil} title="修改快捷键" onClick={() => edit(s)} />
          )}
        </div>
      </Row>
    );
  }
  return (
    <>
      <div className="between section-line">
        <h2>仅本机响应</h2>
        <IconButton icon={Plus} title="添加" onClick={() => edit({ id: "", keys: [], label: "" })} />
      </div>
      {!!p.localKeys.length && <div className="grouped">{p.localKeys.map((k) => keys(k, true))}</div>}
      <div className="between section-line">
        <h2>功能快捷键</h2>
        <IconButton
          icon={RotateCcw}
          title="还原默认按键"
          onClick={() => configure({ shortcuts: DEFAULT_SHORTCUTS })}
        />
      </div>
      <div className="grouped">{p.shortcuts.map((k) => keys(k))}</div>
      <Sheet title={draft?.label || "添加本机快捷键"} open={!!draft} close={() => setDraft(undefined)}>
        {draft && (
          <div className="form">
            {!draft.id && (
              <Input
                placeholder="用途"
                maxLength={24}
                value={draft.label}
                onChange={(e) => setDraft({ ...draft, label: e.target.value })}
              />
            )}
            <Input
              autoFocus
              readOnly
              placeholder="按下组合键"
              value={draft.keys.join(" + ")}
              onKeyDown={(e) => {
                if (["Control", "Meta", "Shift", "Alt", "Escape", "Tab"].includes(e.key)) return;
                e.preventDefault();
                const key = e.key.length === 1 ? e.key.toUpperCase() : e.key;
                const keys = [
                  e.ctrlKey ? "Ctrl" : "",
                  e.altKey ? "Alt" : "",
                  e.shiftKey ? "Shift" : "",
                  e.metaKey ? "Meta" : "",
                  key,
                ].filter(Boolean);
                const used = [...p.shortcuts, ...p.localKeys].some(
                  (s) => s.id !== draft.id && s.keys.join("+") === keys.join("+"),
                );
                setError(used ? "该组合键已被占用" : keys.length < 2 ? "请包含修饰键" : "");
                setDraft({ ...draft, keys });
              }}
            />
            {error && <p className="error">{error}</p>}
            <Button
              variant="primary"
              disabled={!draft.keys.length || !!error || !draft.label.trim()}
              onClick={() => {
                configure(
                  draft.id
                    ? { shortcuts: p.shortcuts.map((s) => (s.id === draft.id ? draft : s)) }
                    : { localKeys: [...p.localKeys, { ...draft, id: crypto.randomUUID() }] },
                );
                setDraft(undefined);
              }}
            >
              保存
            </Button>
          </div>
        )}
      </Sheet>
    </>
  );
}

export function SettingsPage({
  nav,
  initialTab = "general",
}: {
  nav: AppNavActions;
  initialTab?: SettingsTab;
}) {
  const { prefs: p, configure } = nav;
  const [secret, setSecret] = useState<"lock" | "customCode">();
  const [draft, setDraft] = useState("");
  const [tested, setTested] = useState("");
  const toggle = (key: keyof Preferences, label: string) => (
    <Row label={label}>
      <Switch aria-label={label} checked={!!p[key]} onChange={(v) => configure({ [key]: v })} />
    </Row>
  );
  const choose = (key: keyof Preferences, label: string, values: string[]) => (
    <Row label={label}>
      <Select
        className="w-44"
        value={String(p[key])}
        options={values.map((value) => ({ value, label: value }))}
        onChange={(e) => {
          const v = e.target.value;
          if (v === "固定验证码" && !p.customCode) {
            setDraft("");
            setSecret("customCode");
          } else configure({ [key]: v });
        }}
      />
    </Row>
  );
  const field = (key: keyof Preferences, label: string) => (
    <Row label={label}>
      <div className="field">
        <Input
          aria-label={label}
          value={String(p[key])}
          onChange={(e) => {
            configure({ [key]: e.target.value });
            setTested("");
          }}
        />
      </div>
    </Row>
  );
  return (
    <div className="page settings">
      <div className="settings-tabs">
        {tabs.map(([key, name, Icon]) => (
          <button
            key={key}
            aria-pressed={key === initialTab}
            onClick={() => nav.navigate({ kind: "settings", tab: key })}
          >
            <Icon size={17} />
            {name}
          </button>
        ))}
      </div>
      <motion.div
        key={initialTab}
        initial={{ opacity: 0.3, y: 3 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.16 }}
      >
        {initialTab === "general" && (
          <>
            <h2>外观与窗口</h2>
            <div className="grouped">
              <Row label="外观">
                <Segment
                  items={["浅色", "暗色"]}
                  value={nav.theme === "dark" ? "暗色" : "浅色"}
                  onChange={(v) => nav.setTheme(v === "暗色" ? "dark" : "light")}
                />
              </Row>
              {choose("closeAction", "关闭窗口时", ["后台运行", "退出应用"])}
            </div>
            <h2>启动与运行</h2>
            <div className="grouped">
              {toggle("autoStart", "开机自动启动")}
              {toggle("wake", "允许远程唤醒")}
              {toggle("awake", "被控时防止电脑休眠")}
              {toggle("update", "自动更新")}
            </div>
            <h2>交互与文件</h2>
            <div className="grouped">
              {toggle("dragFile", "拖入文件时显示发送浮窗")}
              {toggle("detect", "粘贴时识别设备 ID")}
              {field("receivePath", "移动设备文件接收目录")}
            </div>
          </>
        )}
        {initialTab === "security" && (
          <>
            <h2>远程访问</h2>
            <div className="grouped">
              {toggle("allowRemote", "本机允许被远程")}
              {toggle("allowAccount", "允许同账号设备控制本机")}
              {toggle("allowAssist", "允许他人远程协助")}
              {toggle("allowFiles", "被协助时允许文件互传")}
              {choose("verification", "验证方式", ["临时验证码", "固定验证码", "手动确认"])}
              {p.verification === "固定验证码" && (
                <Row label="设备验证码">
                  <button
                    className="link"
                    onClick={() => {
                      setSecret("customCode");
                      setDraft("");
                    }}
                  >
                    更改
                  </button>
                </Row>
              )}
            </div>
            <h2>本机保护</h2>
            <div className="grouped">
              <Row label="客户端锁定">
                <Switch
                  checked={!!p.lock}
                  onChange={(v) => {
                    if (v) {
                      setSecret("lock");
                      setDraft("");
                    } else configure({ lock: "" });
                  }}
                />
              </Row>
            </div>
          </>
        )}
        {initialTab === "keyboard" && (
          <>
            <KeySettings nav={nav} />
            <h2>远控 macOS 按键映射</h2>
            <div className="grouped">
              {choose("winKey", "Windows", ["Command", "Control", "Option"])}
              {choose("altKey", "Alt", ["Option", "Command", "Control"])}
            </div>
          </>
        )}
        {initialTab === "network" && (
          <>
            <h2>代理设置</h2>
            <div className="grouped">
              {choose("proxy", "代理协议", ["不使用代理", "HTTP", "SOCKS5"])}
              {p.proxy !== "不使用代理" && (
                <>
                  {field("host", "服务器地址")}
                  {field("port", "端口")}
                  <Row label="用户名">
                    <div className="field">
                      <Input autoComplete="off" placeholder="选填" />
                    </div>
                  </Row>
                  <Row label="密码">
                    <div className="field">
                      <Input type="password" autoComplete="off" placeholder="选填" />
                    </div>
                  </Row>
                  <Row label={tested}>
                    <Button
                      size="sm"
                      onClick={() =>
                        setTested(
                          p.host.trim() && /^\d+$/.test(p.port) && +p.port > 0 && +p.port < 65536
                            ? "地址与端口格式正确"
                            : "请检查地址与端口",
                        )
                      }
                    >
                      检查配置
                    </Button>
                  </Row>
                </>
              )}
            </div>
            <h2>控制服务器</h2>
            <div className="grouped">
              {field("server", "服务器地址")}
              <Row label="局域网自动发现">
                <button
                  className="link"
                  onClick={() => configure({ server: "signal.linkpulse.local:443" })}
                >
                  恢复默认地址
                </button>
              </Row>
            </div>
          </>
        )}
      </motion.div>
      <Sheet
        title={secret === "lock" ? "设置锁定密码" : "设置固定验证码"}
        open={!!secret}
        close={() => setSecret(undefined)}
      >
        <div className="form">
          <Input
            type="password"
            autoFocus
            placeholder={secret === "lock" ? "4 至 16 位密码" : "6 位字母或数字"}
            maxLength={secret === "lock" ? 16 : 6}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
          />
          <Button
            variant="primary"
            disabled={secret === "lock" ? draft.trim().length < 4 : !/^[a-z0-9]{6}$/i.test(draft)}
            onClick={() => {
              configure(
                secret === "lock"
                  ? { lock: draft }
                  : { customCode: draft.toUpperCase(), verification: "固定验证码" },
              );
              setDraft("");
              setSecret(undefined);
            }}
          >
            保存
          </Button>
        </div>
      </Sheet>
    </div>
  );
}

export function LoginAccountPage({ nav }: { nav: AppNavActions }) {
  const [tab, setTab] = useState("密码登录");
  const [user, setUser] = useState("");
  const [seed, setSeed] = useState(() => crypto.randomUUID());
  const qr = useMemo(() => encodeQr("linkpulse://login/" + seed, { ecc: "M", border: 3 }), [seed]);
  return (
    <div className="login">
      <Mark />
      <h1>瞬连 LinkPulse</h1>
      {nav.account ? (
        <>
          <p>{nav.account}</p>
          <Button variant="secondary" onClick={() => nav.setAccount("")}>
            退出登录
          </Button>
        </>
      ) : (
        <>
          <Segment value={tab} items={["密码登录", "扫码登录"]} onChange={setTab} />
          <motion.div
            className="w-full"
            key={tab}
            initial={{ opacity: 0, y: 5 }}
            animate={{ opacity: 1, y: 0 }}
          >
            {tab === "密码登录" ? (
              <form
                className="form"
                onSubmit={(e) => {
                  e.preventDefault();
                  nav.setAccount(user.trim());
                }}
              >
                <Input
                  required
                  value={user}
                  placeholder="手机号或邮箱"
                  maxLength={72}
                  autoComplete="username"
                  onChange={(e) => setUser(e.target.value)}
                />
                <Input required type="password" placeholder="密码" autoComplete="current-password" />
                <Button type="submit" variant="primary" disabled={!user.trim()}>
                  登录
                </Button>
              </form>
            ) : (
              <div className="form">
                <svg
                  viewBox={"0 0 " + qr.size + " " + qr.size}
                  className="qr"
                  aria-label="登录二维码"
                  shapeRendering="crispEdges"
                >
                  {qr.data.map((row, y) =>
                    row.map((v, x) => (v ? <rect key={x} x={x} y={y} width="1" height="1" /> : null)),
                  )}
                </svg>
                <button className="link" onClick={() => setSeed(crypto.randomUUID())}>
                  <RefreshCw size={14} />
                  刷新二维码
                </button>
              </div>
            )}
          </motion.div>
          <button className="link" onClick={() => nav.navigate({ kind: "all-devices" })}>
            仅使用局域网
          </button>
        </>
      )}
    </div>
  );
}
