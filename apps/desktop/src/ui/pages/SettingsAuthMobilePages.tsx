import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Badge, Button, Input, Select, Switch, useToast } from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  CheckCircle2,
  ChevronRight,
  ClipboardCheck,
  Eye,
  EyeOff,
  FolderOpen,
  FolderSync,
  Globe,
  LayoutGrid,
  Lock,
  LogOut,
  Monitor,
  Pencil,
  Power,
  QrCode,
  RefreshCw,
  Server,
  Shield,
  X,
} from "lucide-react";
import {
  createQrLogin,
  DEFAULT_SERVER_URL,
  HOST_TOOL_CONSENT_OPTIONS,
  loginAccount,
  logoutAccount,
  normalizeControllerSpki,
  normalizeToolPermission,
  pollQrLogin,
  registerAccount,
  type DesktopPrefsUpdatePatch,
} from "../../lib/tauriBridge";
import {
  classifyPermissionPreset,
  FULL_CONTROL_PERMISSION,
  TOOL_PERMISSION_NONE,
  VIEW_ONLY_PERMISSION,
  type DesktopPreferences,
  type DesktopShortcutBinding,
  type PairedEngineClient,
  type ProxyProtocol,
  type QrSessionCreateResponse,
  type QrSessionState,
  type RemoteAuthPolicy,
  type ToolPermission,
} from "../../types";
import {
  AUTH_POLICY_OPTIONS,
  buildQrSvgPath,
  DEFAULT_DESKTOP_SHORTCUTS,
  formatTrustOrigin,
  HostDiagnosticsPanel,
  IconButton,
  isHostControllerOnly,
  Mark,
  OsTile,
  Sheet,
  shortSpki,
  TccPermissionsCard,
  useDesktopUi,
} from "../OsIcon";
import { desktopStore, useDesktopStore, type DesktopStore } from "../store";
import type { AppNavActions, SettingsTab } from "../types";

const SETTINGS_TABS: ReadonlyArray<readonly [SettingsTab, string]> = [
  ["general", "常规"],
  ["security", "安全"],
  ["keyboard", "键盘"],
  ["network", "网络"],
];

function SettingCardRow({
  icon,
  label,
  subtitle,
  indented = false,
  children,
}: {
  icon?: ReactNode;
  label: string;
  subtitle?: string;
  indented?: boolean;
  children: ReactNode;
}) {
  return (
    <div
      className={`uu-card-row px-5 py-4 flex items-center justify-between gap-4 ${
        indented ? "pl-[54px] border-t border-[#eef0f4]" : ""
      }`}
    >
      <div className="flex items-center gap-3.5 min-w-0">
        {!indented && icon && <span className="text-[#374151] shrink-0">{icon}</span>}
        <div className="min-w-0">
          <div className="text-[14px] text-[#1f2329]">{label}</div>
          {subtitle && (
            <div className="text-[12px] text-[#8f959e] mt-0.5 leading-snug">{subtitle}</div>
          )}
        </div>
      </div>
      <div className="flex items-center gap-2.5 shrink-0">{children}</div>
    </div>
  );
}

function UuSwitchControl({
  checked,
  disabled,
  ariaLabel,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  ariaLabel: string;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-center gap-2.5 shrink-0">
      <span className="text-[13px] text-[#555c68]">{checked ? "开" : "关"}</span>
      <Switch
        aria-label={ariaLabel}
        checked={checked}
        disabled={disabled}
        onChange={onChange}
      />
    </div>
  );
}

function KeySettings() {
  const ui = useDesktopUi();
  const shortcuts = ui.desktopPrefsState?.shortcuts?.length
    ? ui.desktopPrefsState.shortcuts
    : DEFAULT_DESKTOP_SHORTCUTS;
  const localKeys = ui.desktopPrefsState?.local_only_keys ?? [];

  const [draft, setDraft] = useState<DesktopShortcutBinding>();
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const edit = (item: DesktopShortcutBinding) => {
    setDraft(item);
    setError("");
  };

  const commitShortcuts = async (patch: Partial<DesktopPreferences>) => {
    setSaving(true);
    try {
      await ui.updateDesktopPrefs(patch);
    } catch {
      // Toast surfaced inside context
    } finally {
      setSaving(false);
    }
  };

  function renderKeyRow(s: DesktopShortcutBinding, local = false) {
    return (
      <div
        key={s.id}
        className="pl-[24px] pr-5 py-3 flex items-center justify-between gap-3 text-[13.5px]"
      >
        <span className="text-[#1f2329] truncate">{s.label}</span>
        <div className="flex items-center gap-1.5 shrink-0">
          {s.keys.map((key) => (
            <kbd
              key={key}
              className="inline-flex items-center justify-center min-w-[26px] h-6 px-2 rounded-[5px] bg-[#e8f2ff] text-[#266eff] text-[12px] font-medium"
            >
              {key}
            </kbd>
          ))}
          {!s.keys.length && <small className="text-[#8f959e]">未设置</small>}
          {local ? (
            <IconButton
              icon={X}
              title="删除"
              disabled={saving}
              onClick={() =>
                void commitShortcuts({
                  local_only_keys: localKeys.filter((x) => x.id !== s.id),
                })
              }
            />
          ) : (
            <IconButton
              icon={Pencil}
              title="修改快捷键"
              disabled={saving}
              onClick={() => edit(s)}
            />
          )}
        </div>
      </div>
    );
  }

  return (
    <>
      <div className="uu-card overflow-hidden">
        <div className="px-5 py-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-[14px] font-medium text-[#1f2329]">仅本机响应</div>
            <div className="text-[12px] text-[#8f959e] mt-0.5">
              远控时按下以下快捷键，仅在控制端本地响应，不会发送到被控端。
            </div>
          </div>
          <button
            type="button"
            className="uu-btn h-8 px-4 rounded-[6px] border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
            onClick={() => edit({ id: "", keys: [], label: "" })}
          >
            添加
          </button>
        </div>
        <div className="border-t border-[#eef0f4] divide-y divide-[#eef0f4]">
          {localKeys.length > 0 ? (
            localKeys.map((k) => renderKeyRow(k, true))
          ) : (
            <div className="px-5 py-3.5 text-[13px] text-[#8f959e]">当前暂无配置</div>
          )}
        </div>
      </div>

      <div className="uu-card overflow-hidden">
        <div className="px-5 py-4 flex items-center justify-between gap-3 border-b border-[#eef0f4]">
          <div>
            <div className="text-[14px] font-medium text-[#1f2329]">功能快捷键</div>
            <div className="text-[12px] text-[#8f959e] mt-0.5">
              按下以下快捷键时，仅在本地触发对应功能，不会发送到被控端。
            </div>
          </div>
          <button
            type="button"
            disabled={saving}
            className="uu-btn h-8 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
            onClick={() => void commitShortcuts({ shortcuts: DEFAULT_DESKTOP_SHORTCUTS })}
          >
            还原默认按键
          </button>
        </div>
        <div className="divide-y divide-[#eef0f4]">{shortcuts.map((k) => renderKeyRow(k))}</div>
      </div>

      <Sheet
        title={draft?.label || "添加本机快捷键"}
        open={!!draft}
        close={() => setDraft(undefined)}
      >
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
                const used = [...shortcuts, ...localKeys].some(
                  (s) => s.id !== draft.id && s.keys.join("+") === keys.join("+")
                );
                setError(used ? "该组合键已被占用" : keys.length < 2 ? "请包含修饰键" : "");
                setDraft({ ...draft, keys });
              }}
            />
            {error && <p className="error">{error}</p>}
            <Button
              variant="primary"
              disabled={!draft.keys.length || !!error || !draft.label.trim() || saving}
              loading={saving}
              onClick={async () => {
                const nextPatch: Partial<DesktopPreferences> = draft.id
                  ? { shortcuts: shortcuts.map((s) => (s.id === draft.id ? draft : s)) }
                  : { local_only_keys: [...localKeys, { ...draft, id: crypto.randomUUID() }] };
                await commitShortcuts(nextPatch);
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

/** Resolves current host-side tool consent for a paired controller, defaulting strictly to TOOL_PERMISSION_NONE. */
export function resolveTrustedClientToolConsent(
  consentMap: Record<string, ToolPermission>,
  spkiSha256: string | null | undefined
): ToolPermission {
  const key = normalizeControllerSpki(spkiSha256);
  if (!key) return { ...TOOL_PERMISSION_NONE };
  const stored = consentMap[key];
  return stored ? normalizeToolPermission(stored) : { ...TOOL_PERMISSION_NONE };
}

/** Immutably toggles a single host-side tool consent flag for a paired controller. */
export function toggleTrustedClientToolConsent(
  current: ToolPermission,
  key: keyof ToolPermission,
  checked: boolean
): ToolPermission {
  return {
    ...normalizeToolPermission(current),
    [key]: Boolean(checked),
  };
}

/** Builds a `desktop_prefs_update` patch matching Rust `ControllerToolConsentPatch` (`business_commands.rs`). */
export function buildControllerToolConsentPatch(
  controllerSpkiSha256: string,
  tools: Partial<ToolPermission> | null | undefined
): DesktopPrefsUpdatePatch {
  const normalizedSpki = normalizeControllerSpki(controllerSpkiSha256);
  if (!normalizedSpki) {
    throw new Error("缺少有效的控制端 SPKI 证书指纹，无法配置主机工具授权");
  }
  return {
    controller_tool_consent: {
      controller_spki_sha256: normalizedSpki,
      tools: normalizeToolPermission(tools),
    },
  };
}

/** Persists explicit host-side tool consent for a paired controller via `updateDesktopPrefs` (`desktop_prefs_update`). */
export async function saveControllerToolConsentAction(
  updateDesktopPrefsFn: (patch: Partial<DesktopPreferences>) => Promise<void>,
  controllerSpkiSha256: string,
  tools: Partial<ToolPermission> | null | undefined,
  store: Pick<DesktopStore, "setControllerToolConsentLocal"> = desktopStore
): Promise<ToolPermission> {
  const patch = buildControllerToolConsentPatch(controllerSpkiSha256, tools);
  const normalizedTools = normalizeToolPermission(tools);
  await updateDesktopPrefsFn(patch);
  store.setControllerToolConsentLocal(controllerSpkiSha256, normalizedTools);
  return normalizedTools;
}

function toolPermissionsEqual(a: ToolPermission, b: ToolPermission): boolean {
  return (
    a.clipboard_read === b.clipboard_read &&
    a.clipboard_write === b.clipboard_write &&
    a.file_upload === b.file_upload &&
    a.file_download === b.file_download &&
    a.terminal === b.terminal &&
    a.port_mapping === b.port_mapping
  );
}

/** Admin Surface ③: Trusted Clients & Trusted Hosts Management Panel */
export function TrustedDevicesPanel({
  store: storeProp = desktopStore,
}: {
  store?: DesktopStore;
} = {}) {
  const store = useDesktopStore(storeProp);
  const ui = useDesktopUi();
  const { showToast } = useToast();
  const [refreshing, setRefreshing] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [savingToolsSpki, setSavingToolsSpki] = useState<string | null>(null);
  const [toolDrafts, setToolDrafts] = useState<Record<string, ToolPermission>>({});

  const clients = ui.trustedClientsState;
  const hosts = ui.trustedHostsState;

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await ui.refreshTrustedLists();
    } finally {
      setRefreshing(false);
    }
  };

  const handleClientPreset = async (client: PairedEngineClient, mode: "full" | "view") => {
    setBusyId(client.uuid);
    try {
      const nextPerm = mode === "full" ? FULL_CONTROL_PERMISSION : VIEW_ONLY_PERMISSION;
      await ui.updateTrustedClientPerm(client.uuid, nextPerm, client.always_use_virtual_display);
    } catch {
      // Toast surfaced inside context
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeClient = async (uuid: string, spkiSha256?: string | null) => {
    setBusyId(uuid);
    try {
      await ui.revokeTrustedClient(uuid);
      const spkiKey = normalizeControllerSpki(spkiSha256);
      if (spkiKey) {
        storeProp.setControllerToolConsentLocal(spkiKey, null);
        setToolDrafts((prev) => {
          if (!(spkiKey in prev)) return prev;
          const next = { ...prev };
          delete next[spkiKey];
          return next;
        });
      }
    } catch {
      // Toast surfaced inside context
    } finally {
      setBusyId(null);
    }
  };

  const handleSaveClientToolConsent = async (
    spkiSha256: string,
    nextTools: ToolPermission,
    isReset = false
  ) => {
    const spkiKey = normalizeControllerSpki(spkiSha256);
    if (!spkiKey || savingToolsSpki === spkiKey) return;
    setSavingToolsSpki(spkiKey);
    try {
      await saveControllerToolConsentAction(ui.updateDesktopPrefs, spkiKey, nextTools, storeProp);
      setToolDrafts((prev) => {
        if (!(spkiKey in prev)) return prev;
        const next = { ...prev };
        delete next[spkiKey];
        return next;
      });
      showToast(isReset ? "已重置为最小权限（关闭全部主机工具）" : "已保存该控制端主机工具授权", {
        type: "success",
      });
    } catch {
      // Toast surfaced inside context
    } finally {
      setSavingToolsSpki(null);
    }
  };

  const handleDisconnectClient = async (uuid: string) => {
    setBusyId(uuid);
    try {
      await ui.disconnectActiveHostSession(uuid);
    } catch {
      // Toast surfaced inside context
    } finally {
      setBusyId(null);
    }
  };

  const handleRemoveHost = async (deviceId: string) => {
    setBusyId(deviceId);
    try {
      await ui.removeTrustedHostRecord(deviceId);
    } catch {
      // Toast surfaced inside context
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="between">
        <div className="flex items-center gap-2">
          <h2 className="text-[13.5px] font-semibold text-[#1f2329]">已信任设备管理</h2>
          <Badge variant="secondary">{clients.length + hosts.length}</Badge>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => ui.openLanPairModal()}>
            <QrCode size={13} />
            信任码配对
          </Button>
          <Button
            size="sm"
            variant="secondary"
            loading={refreshing}
            loadingText="刷新中…"
            onClick={() => void handleRefresh()}
          >
            <RefreshCw size={13} />
            刷新
          </Button>
        </div>
      </div>

      {/* Paired Clients Allowed to Control This Host */}
      <div className="grouped">
        <div className="between">
          <b>允许控制本机的客户端（{clients.length}）</b>
          <small>可随时降权为仅观看、调整主机工具显式授权、断开或撤销信任</small>
        </div>
        {clients.length === 0 ? (
          <p className="px-4 py-3 meta">
            暂无已配对控制端设备。完成首次局域网扫码或 6 位核验码配对后将自动记录在此处。
          </p>
        ) : (
          clients.map((client) => {
            const preset = classifyPermissionPreset(client.permission);
            const busy = busyId === client.uuid;
            const fp = shortSpki(client.spki_sha256);
            const spkiKey = normalizeControllerSpki(client.spki_sha256);
            const savedTools = resolveTrustedClientToolConsent(
              store.controllerToolConsent,
              client.spki_sha256
            );
            const activeTools = (spkiKey && toolDrafts[spkiKey]) || savedTools;
            const enabledToolCount = Object.values(activeTools).filter(Boolean).length;
            const hasUnsavedTools = Boolean(
              spkiKey && !toolPermissionsEqual(activeTools, savedTools)
            );
            const savingTools = Boolean(spkiKey && savingToolsSpki === spkiKey);
            return (
              <div key={client.uuid} className="flex flex-col gap-2.5 py-3 px-4">
                <div className="between flex-wrap gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <b className="truncate">{client.name}</b>
                      {client.connected && <Badge variant="success">已连接</Badge>}
                      {client.always_use_virtual_display && <Badge variant="info">虚拟屏</Badge>}
                    </div>
                    {fp && <small className="mono">SPKI {fp}</small>}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <Button
                      size="sm"
                      variant={preset === "full_control" ? "primary" : "secondary"}
                      disabled={busy}
                      onClick={() => void handleClientPreset(client, "full")}
                    >
                      完整控制
                    </Button>
                    <Button
                      size="sm"
                      variant={preset === "view_only" ? "primary" : "secondary"}
                      disabled={busy}
                      onClick={() => void handleClientPreset(client, "view")}
                    >
                      仅观看
                    </Button>
                    {client.connected && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleDisconnectClient(client.uuid)}
                      >
                        断开
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={busy}
                      onClick={() => void handleRevokeClient(client.uuid, client.spki_sha256)}
                    >
                      解除信任
                    </Button>
                  </div>
                </div>

                {/* C03: Host-side explicit tool consent per paired controller SPKI (defaults to TOOL_PERMISSION_NONE) */}
                <div
                  className="rounded-[8px] border border-[#e5e7ec] bg-[#f7f8fa] px-3 py-2.5 flex flex-col gap-2"
                  data-testid={`trusted-client-tool-consent-${client.uuid}`}
                >
                  <div className="between flex-wrap gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium text-[#1f2329]">
                        主机工具显式授权（:48191）
                      </span>
                      <Badge variant={enabledToolCount > 0 ? "info" : "secondary"}>
                        {enabledToolCount > 0 ? `已开放 ${enabledToolCount} 项` : "默认全部关闭"}
                      </Badge>
                    </div>
                    {spkiKey && (
                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busy || savingTools}
                          onClick={() =>
                            void handleSaveClientToolConsent(
                              spkiKey,
                              { ...TOOL_PERMISSION_NONE },
                              true
                            )
                          }
                        >
                          重置最小权限
                        </Button>
                        <Button
                          size="sm"
                          variant={hasUnsavedTools ? "primary" : "secondary"}
                          disabled={busy || savingTools}
                          loading={savingTools}
                          loadingText="保存中…"
                          onClick={() =>
                            void handleSaveClientToolConsent(spkiKey, activeTools, false)
                          }
                        >
                          保存工具授权
                        </Button>
                      </div>
                    )}
                  </div>

                  {spkiKey ? (
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-3 gap-y-2">
                      {HOST_TOOL_CONSENT_OPTIONS.map((opt) => (
                        <label
                          key={opt.key}
                          className="flex items-center gap-2 text-xs text-[#1f2329] cursor-pointer select-none"
                          title={opt.description}
                        >
                          <input
                            type="checkbox"
                            data-testid={`trusted-client-tool-${client.uuid}-${opt.key}`}
                            aria-label={`${client.name} ${opt.label}`}
                            checked={activeTools[opt.key]}
                            disabled={busy || savingTools}
                            onChange={(e) => {
                              const nextChecked = e.target.checked;
                              setToolDrafts((prev) => ({
                                ...prev,
                                [spkiKey]: toggleTrustedClientToolConsent(
                                  prev[spkiKey] ?? savedTools,
                                  opt.key,
                                  nextChecked
                                ),
                              }));
                            }}
                          />
                          <span>{opt.label}</span>
                        </label>
                      ))}
                    </div>
                  ) : (
                    <small className="meta">
                      该客户端未绑定 SPKI 证书指纹，按最小权限策略默认关闭所有主机工具。
                    </small>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Trusted Remote Hosts on Controller Side */}
      <div className="grouped">
        <div className="between">
          <b>本机已信任的远端主机（{hosts.length}）</b>
          <small>已固定 SPKI 证书指纹，下次直连免重验</small>
        </div>
        {hosts.length === 0 ? (
          <p className="px-4 py-3 meta">
            暂无已固定的远端主机记录，通过局域网信任码或核验码配对后将显示于此。
          </p>
        ) : (
          hosts.map((host) => {
            const busy = busyId === host.device_id;
            return (
              <div key={host.device_id} className="between flex-wrap gap-2 py-2.5 px-4">
                <div className="flex items-center gap-2.5 min-w-0">
                  <OsTile size="sm" os={host.os} />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <b className="truncate">{host.name}</b>
                      <Badge variant="secondary">{formatTrustOrigin(host.origin)}</Badge>
                    </div>
                    <small className="mono">
                      {host.last_known_addr ?? "局域网已固定"} ·{" "}
                      {shortSpki(host.spki_sha256) ?? "SPKI 已固定"}
                    </small>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={busy}
                  onClick={() => void handleRemoveHost(host.device_id)}
                >
                  移除信任
                </Button>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

/** Admin Surface ⑥: 3-tier RemoteAuthPolicy Selector */
function AuthPolicySelector() {
  const ui = useDesktopUi();
  const [savingPolicy, setSavingPolicy] = useState<RemoteAuthPolicy | null>(null);
  const current = ui.authPolicyState;

  const handleSelect = async (policy: RemoteAuthPolicy) => {
    if (policy === current || savingPolicy) return;
    setSavingPolicy(policy);
    try {
      await ui.selectAuthPolicy(policy);
    } catch {
      // Toast surfaced inside context
    } finally {
      setSavingPolicy(null);
    }
  };

  return (
    <div className="grouped" role="radiogroup" aria-label="远程鉴权策略">
      {AUTH_POLICY_OPTIONS.map((opt) => {
        const selected = current === opt.value;
        const busy = savingPolicy === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={selected}
            disabled={Boolean(savingPolicy)}
            onClick={() => void handleSelect(opt.value)}
            className="w-full text-left px-4 py-3 flex items-start justify-between gap-3 transition-colors"
            style={{
              background: selected ? "var(--uu-blue-soft, #e8f2ff)" : "transparent",
              color: selected ? "var(--uu-blue, #266eff)" : "var(--ink-1, #1f2329)",
            }}
          >
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <b>{opt.title}</b>
                <Badge variant={selected ? "info" : "secondary"}>{opt.badge}</Badge>
              </div>
              <small className="block mt-1 leading-relaxed text-[#555c68]">{opt.subtitle}</small>
            </div>
            <div className="pt-0.5 shrink-0">
              {busy ? (
                <small>保存中…</small>
              ) : selected ? (
                <CheckCircle2 size={17} />
              ) : (
                <span className="inline-block w-4 h-4 rounded-full border border-[#d8dde6]" />
              )}
            </div>
          </button>
        );
      })}
    </div>
  );
}

export function SettingsPage({
  nav,
  initialTab = "general",
  store: storeProp = desktopStore,
}: {
  nav: AppNavActions;
  initialTab?: SettingsTab;
  store?: DesktopStore;
}) {
  const store = useDesktopStore(storeProp);
  const ui = useDesktopUi();
  const { showToast } = useToast();

  const dp = ui.desktopPrefsState;
  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const allowRemoteOn = hostStatus?.allow_remote ?? store.localHost.allow_remote;
  const prefsUnavailable = store.unavailableCommands.includes("desktop_prefs_get");
  const lockUnavailable = store.unavailableCommands.includes("client_lock_status");
  const clientLock = ui.clientLockState;

  const [receiveDirDraft, setReceiveDirDraft] = useState(dp?.receive_dir ?? "~/Downloads/LinkPulse");
  const [editingReceiveDir, setEditingReceiveDir] = useState(false);
  const [proxyHostDraft, setProxyHostDraft] = useState(dp?.proxy_host ?? "127.0.0.1");
  const [proxyPortDraft, setProxyPortDraft] = useState(dp?.proxy_port ? String(dp.proxy_port) : "");
  const [proxyCheckMsg, setProxyCheckMsg] = useState("");
  const [serverDraft, setServerDraft] = useState(store.auth.server_url || DEFAULT_SERVER_URL);
  const [savingServer, setSavingServer] = useState(false);

  const [lockSheet, setLockSheet] = useState<"set" | "clear" | null>(null);
  const [lockPassDraft, setLockPassDraft] = useState("");
  const [lockConfirmDraft, setLockConfirmDraft] = useState("");
  const [lockError, setLockError] = useState("");
  const [lockSubmitting, setLockSubmitting] = useState(false);

  useEffect(() => {
    if (dp) {
      setReceiveDirDraft(dp.receive_dir);
      setProxyHostDraft(dp.proxy_host);
      setProxyPortDraft(dp.proxy_port ? String(dp.proxy_port) : "");
    }
  }, [dp]);

  useEffect(() => {
    setServerDraft(store.auth.server_url || DEFAULT_SERVER_URL);
  }, [store.auth.server_url]);

  const patchPrefs = async (patch: Partial<DesktopPreferences>) => {
    try {
      await ui.updateDesktopPrefs(patch);
    } catch {
      // Toast surfaced inside context
    }
  };

  const handleSaveServerUrl = async () => {
    const trimmed = serverDraft.trim();
    if (!trimmed || savingServer) return;
    setSavingServer(true);
    try {
      await ui.updateServerUrl(trimmed);
    } finally {
      setSavingServer(false);
    }
  };

  const handleSaveProxy = async () => {
    const protocol: ProxyProtocol = dp?.proxy_protocol ?? "none";
    const parsedPort = proxyPortDraft.trim() ? Number(proxyPortDraft.trim()) : null;
    if (protocol !== "none") {
      if (
        !proxyHostDraft.trim() ||
        !parsedPort ||
        !Number.isInteger(parsedPort) ||
        parsedPort < 1 ||
        parsedPort > 65535
      ) {
        setProxyCheckMsg("请输入有效的代理主机地址和 1-65535 端口");
        return;
      }
    }
    setProxyCheckMsg("");
    await patchPrefs({
      proxy_host: proxyHostDraft.trim() || "127.0.0.1",
      proxy_port: parsedPort,
    });
    showToast("代理配置已保存", { type: "success" });
  };

  const handleLockSheetSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (lockSubmitting) return;
    setLockError("");
    if (lockSheet === "set") {
      if (lockPassDraft.trim().length < 4) {
        setLockError("锁定密码长度至少为 4 位");
        return;
      }
      if (lockPassDraft !== lockConfirmDraft) {
        setLockError("两次输入的密码不一致");
        return;
      }
      setLockSubmitting(true);
      try {
        await ui.setClientLockPassword(lockPassDraft);
        setLockSheet(null);
        setLockPassDraft("");
        setLockConfirmDraft("");
      } catch (err) {
        setLockError(err instanceof Error ? err.message : "设置锁定密码失败");
      } finally {
        setLockSubmitting(false);
      }
    } else if (lockSheet === "clear") {
      if (!lockPassDraft) {
        setLockError("请输入当前锁定密码以确认关闭");
        return;
      }
      setLockSubmitting(true);
      try {
        await ui.clearClientLockPassword(lockPassDraft);
        setLockSheet(null);
        setLockPassDraft("");
      } catch (err) {
        setLockError(err instanceof Error ? err.message : "当前锁定密码校验失败");
      } finally {
        setLockSubmitting(false);
      }
    }
  };

  const currentCloseAction = dp?.close_action === "exit" ? "退出应用" : "后台运行";
  const currentProxyLabel =
    dp?.proxy_protocol === "http"
      ? "HTTP"
      : dp?.proxy_protocol === "socks5"
        ? "SOCKS5"
        : "不使用代理";
  const assistCodeMode = ui.assistIdentityState?.code_mode ?? dp?.assist_code_mode ?? "temporary";

  return (
    <div className="uu-page max-w-[720px]">
      <h1 className="uu-page-title text-[22px] font-bold mb-4">设置</h1>

      {/* 4 Underline Tabs (1:1 UU Remote) */}
      <div className="uu-tabs flex items-center gap-7 mb-5">
        {SETTINGS_TABS.map(([key, name]) => {
          const active = key === initialTab;
          return (
            <button
              key={key}
              type="button"
              aria-pressed={active}
              onClick={() => nav.navigate({ kind: "settings", tab: key })}
              className={`uu-tab pb-2 text-[14px] relative transition-colors ${
                active
                  ? "uu-tab-active text-[#1f2329] font-medium"
                  : "text-[#555c68] hover:text-[#1f2329]"
              }`}
            >
              {name}
              {active && (
                <span className="absolute left-1/2 -translate-x-1/2 bottom-0 w-4 h-[2.5px] rounded-full bg-[#266eff]" />
              )}
            </button>
          );
        })}
      </div>

      {prefsUnavailable && initialTab !== "security" && (
        <div
          role="status"
          className="uu-notice-banner mb-4 px-4 py-3 rounded-[8px] bg-[#f7f8fa] border border-[#eef0f4] text-[12.5px] text-[#555c68]"
        >
          持久化偏好设置接口（desktop_prefs）当前尚未在本地客户端启用，变更可能无法跨重启持久化。
        </div>
      )}

      <motion.div
        key={initialTab}
        initial={{ opacity: 0.35, y: 3 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.14 }}
        className="uu-settings-list space-y-3"
      >
        {/* Tab 1: 常规 (Single-column UU white cards) */}
        {initialTab === "general" && (
          <>
            <div className="uu-card overflow-hidden">
              <SettingCardRow icon={<Power size={16} />} label="开机自动启动">
                <UuSwitchControl
                  ariaLabel="开机自动启动"
                  checked={Boolean(dp?.auto_start)}
                  onChange={(v) => void patchPrefs({ auto_start: v })}
                />
              </SettingCardRow>
              <SettingCardRow
                indented
                label="允许局域网唤醒"
                subtitle="协助配置本设备支持 Wake-on-LAN 远程开机"
              >
                <UuSwitchControl
                  ariaLabel="允许远程唤醒"
                  checked={dp?.allow_wol ?? true}
                  onChange={(v) => void patchPrefs({ allow_wol: v })}
                />
              </SettingCardRow>
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<Monitor size={16} />}
                label="被控时防止休眠"
                subtitle="休眠将导致电脑无法远程控制（强烈推荐开启）"
              >
                <UuSwitchControl
                  ariaLabel="被控时防止电脑休眠"
                  checked={dp?.prevent_sleep_when_hosted ?? true}
                  onChange={(v) => void patchPrefs({ prevent_sleep_when_hosted: v })}
                />
              </SettingCardRow>
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<RefreshCw size={16} />}
                label="自动更新"
                subtitle="开启后会在电脑闲时自动检查更新，避免打扰"
              >
                <UuSwitchControl
                  ariaLabel="自动检查更新"
                  checked={dp?.auto_update ?? true}
                  onChange={(v) => void patchPrefs({ auto_update: v })}
                />
              </SettingCardRow>
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<FolderSync size={16} />}
                label="拖入文件显示发送浮窗"
                subtitle="开启后，可在被控时拖拽文件向主控端快速发送"
              >
                <UuSwitchControl
                  ariaLabel="拖入文件时显示发送浮窗"
                  checked={dp?.drag_file_send_float ?? true}
                  onChange={(v) => void patchPrefs({ drag_file_send_float: v })}
                />
              </SettingCardRow>
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<ClipboardCheck size={16} />}
                label="自动识别剪贴板设备 ID"
                subtitle="开启后，可检测剪贴板中的 9 位协助 ID 快速发起远控"
              >
                <UuSwitchControl
                  ariaLabel="粘贴时自动识别 9 位设备 ID"
                  checked={Boolean(dp?.detect_clipboard_device_id)}
                  onChange={(v) => void patchPrefs({ detect_clipboard_device_id: v })}
                />
              </SettingCardRow>
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<FolderOpen size={16} />}
                label="文件接收路径"
                subtitle={dp?.receive_dir ?? receiveDirDraft}
              >
                <button
                  type="button"
                  title="修改接收路径"
                  aria-label="修改接收路径"
                  onClick={() => setEditingReceiveDir((prev) => !prev)}
                  className="uu-btn h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
                >
                  {editingReceiveDir ? "收起" : "修改"}
                </button>
              </SettingCardRow>
              {editingReceiveDir && (
                <div className="pl-[54px] pr-5 py-3 border-t border-[#eef0f4] flex items-center gap-2">
                  <Input
                    aria-label="默认文件接收目录"
                    value={receiveDirDraft}
                    onChange={(e) => setReceiveDirDraft(e.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={receiveDirDraft.trim() === (dp?.receive_dir ?? "")}
                    onClick={async () => {
                      await patchPrefs({ receive_dir: receiveDirDraft.trim() });
                      setEditingReceiveDir(false);
                    }}
                  >
                    保存
                  </Button>
                </div>
              )}
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow icon={<Monitor size={16} />} label="关闭主窗口行为">
                <Select
                  className="w-40"
                  value={currentCloseAction}
                  options={[
                    { value: "后台运行", label: "隐藏至系统托盘" },
                    { value: "退出应用", label: "退出程序" },
                  ]}
                  onChange={(e) => {
                    const isExit = e.target.value === "退出应用";
                    void patchPrefs({
                      close_action: isExit ? "exit" : "hide_to_tray",
                      close_to_tray: !isExit,
                    });
                  }}
                />
              </SettingCardRow>
            </div>
          </>
        )}

        {/* Tab 2: 安全 (ONLY 5 primary UU white cards + 1 collapsed <details> drawer) */}
        {initialTab === "security" && (
          <>
            {/* Card 1: 允许同账号控制本设备 + 允许本机被远程 */}
            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<Monitor size={16} />}
                label="允许同账号控制本设备"
              >
                <UuSwitchControl
                  ariaLabel="允许同账号设备控制本机"
                  checked={dp?.allow_same_account ?? true}
                  onChange={(v) => void patchPrefs({ allow_same_account: v })}
                />
              </SettingCardRow>
              <SettingCardRow
                indented
                label="允许本机被远程"
                subtitle={
                  controllerOnly
                    ? "当前设备仅支持主控模式，暂不支持开启被控"
                    : "关闭后将立即断开当前远控会话并停止被控服务"
                }
              >
                <UuSwitchControl
                  ariaLabel="本机允许被远程"
                  checked={allowRemoteOn}
                  disabled={controllerOnly}
                  onChange={(v) => void ui.toggleAllowRemote(v)}
                />
              </SettingCardRow>
            </div>

            {/* Card 2: 允许他人远程协助 */}
            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<LayoutGrid size={16} />}
                label="允许他人远程协助"
              >
                <UuSwitchControl
                  ariaLabel="允许他人远程协助"
                  checked={ui.assistIdentityState?.allow_assist ?? dp?.allow_assist ?? true}
                  disabled={controllerOnly}
                  onChange={(v) =>
                    void ui.updateAssistConfig(v, assistCodeMode).catch(() => {})
                  }
                />
              </SettingCardRow>
            </div>

            {/* Card 3: 远程协助连接方式 */}
            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<Shield size={16} />}
                label="远程协助连接方式"
                subtitle="通过本机【设备 ID】和【设备验证码】即可发起远程协助"
              >
                <Select
                  className="w-40"
                  value={assistCodeMode}
                  options={[
                    { value: "temporary", label: "仅使用临时验证码" },
                    { value: "manual_only", label: "手动确认连接" },
                  ]}
                  onChange={(e) => {
                    const nextMode =
                      e.target.value === "manual_only" ? "manual_only" : "temporary";
                    void ui
                      .updateAssistConfig(
                        ui.assistIdentityState?.allow_assist ?? dp?.allow_assist ?? true,
                        nextMode
                      )
                      .catch(() => {});
                  }}
                />
              </SettingCardRow>
            </div>

            {/* Card 4: 被远程协助时允许文件互传 */}
            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<FolderSync size={16} />}
                label="被远程协助时允许文件互传"
                subtitle="开启后，可通过复制粘贴、拖拽与主控端双向传输文件"
              >
                <UuSwitchControl
                  ariaLabel="被协助时允许文件互传"
                  checked={Boolean(dp?.allow_assist_file_transfer)}
                  onChange={(v) => void patchPrefs({ allow_assist_file_transfer: v })}
                />
              </SettingCardRow>
            </div>

            {/* Card 5: 客户端锁定 */}
            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<Lock size={16} />}
                label="客户端锁定"
                subtitle={
                  lockUnavailable
                    ? "客户端锁定服务当前未启用"
                    : clientLock?.enabled
                      ? clientLock.algorithm === "argon2id"
                        ? "已开启 · Argon2id 安全哈希保护"
                        : "已开启本地密码锁定"
                      : "防止客户端设置被修改，保障数据与使用安全"
                }
              >
                <UuSwitchControl
                  ariaLabel="客户端锁定"
                  checked={Boolean(clientLock?.enabled)}
                  disabled={lockUnavailable}
                  onChange={(checked) => {
                    setLockPassDraft("");
                    setLockConfirmDraft("");
                    setLockError("");
                    setLockSheet(checked ? "set" : "clear");
                  }}
                />
              </SettingCardRow>
              {clientLock?.enabled && (
                <SettingCardRow indented label="锁定密码管理">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      className="uu-btn h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
                      onClick={() => {
                        setLockPassDraft("");
                        setLockConfirmDraft("");
                        setLockError("");
                        setLockSheet("set");
                      }}
                    >
                      修改密码
                    </button>
                    <button
                      type="button"
                      className="uu-btn uu-btn-primary h-7 px-3 rounded-[6px] bg-[#266eff] hover:bg-[#1a5be6] text-white text-[12.5px] inline-flex items-center gap-1"
                      onClick={() => void ui.lockClientNow()}
                    >
                      <Lock size={12} />
                      立即锁定
                    </button>
                  </div>
                </SettingCardRow>
              )}
            </div>

            {/* Collapsed-by-default Advanced Security Drawer (Preserves 100% SSR & Admin Surfaces) */}
            <details className="uu-advanced-drawer uu-card overflow-hidden">
              <summary className="px-5 py-4 flex items-center justify-between gap-3 cursor-pointer list-none select-none hover:bg-[#fafbfc]">
                <div className="flex items-center gap-3.5 min-w-0">
                  <Shield size={16} className="text-[#374151] shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[14px] text-[#1f2329]">已信任设备与高级安全</div>
                    <div className="text-[12px] text-[#8f959e] mt-0.5">
                      管理已配对设备与主机工具授权、鉴权策略及本机运行态诊断
                    </div>
                  </div>
                </div>
                <ChevronRight size={15} className="text-[#8f959e] shrink-0" />
              </summary>
              <div className="px-5 pb-5 pt-4 border-t border-[#eef0f4] flex flex-col gap-5">
                <TrustedDevicesPanel store={storeProp} />

                <div className="flex flex-col gap-2">
                  <h2 className="text-[13.5px] font-semibold text-[#1f2329]">远程鉴权策略</h2>
                  <AuthPolicySelector />
                </div>

                <div className="flex flex-col gap-2">
                  <h2 className="text-[13.5px] font-semibold text-[#1f2329]">本机被控运行态诊断</h2>
                  <HostDiagnosticsPanel />
                </div>

                <div className="flex flex-col gap-2">
                  <h2 className="text-[13.5px] font-semibold text-[#1f2329]">
                    系统权限引导（macOS TCC · P1 → P0）
                  </h2>
                  <TccPermissionsCard />
                </div>
              </div>
            </details>
          </>
        )}

        {/* Tab 3: 键盘 */}
        {initialTab === "keyboard" && (
          <>
            <KeySettings />

            <div className="uu-card overflow-hidden">
              <div className="px-5 py-4 border-b border-[#eef0f4] flex items-center justify-between">
                <span className="text-[14px] font-medium text-[#1f2329]">macOS 按键映射</span>
                <button
                  type="button"
                  className="uu-btn h-8 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb]"
                  onClick={() =>
                    void patchPrefs({ win_key_map: "Command", alt_key_map: "Option" })
                  }
                >
                  还原默认按键
                </button>
              </div>
              <div className="divide-y divide-[#eef0f4]">
                <div className="pl-[24px] pr-5 py-3 flex items-center justify-between text-[13.5px]">
                  <span className="text-[#1f2329]">Win 键映射为</span>
                  <Select
                    className="w-36"
                    value={dp?.win_key_map ?? "Command"}
                    options={[
                      { value: "Command", label: "Command" },
                      { value: "Control", label: "Control" },
                      { value: "Option", label: "Option" },
                    ]}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === "Command" || val === "Control" || val === "Option") {
                        void patchPrefs({ win_key_map: val });
                      }
                    }}
                  />
                </div>
                <div className="pl-[24px] pr-5 py-3 flex items-center justify-between text-[13.5px]">
                  <span className="text-[#1f2329]">Alt 键映射为</span>
                  <Select
                    className="w-36"
                    value={dp?.alt_key_map ?? "Option"}
                    options={[
                      { value: "Option", label: "Option" },
                      { value: "Command", label: "Command" },
                      { value: "Control", label: "Control" },
                    ]}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === "Option" || val === "Command" || val === "Control") {
                        void patchPrefs({ alt_key_map: val });
                      }
                    }}
                  />
                </div>
              </div>
            </div>
          </>
        )}

        {/* Tab 4: 网络 */}
        {initialTab === "network" && (
          <>
            <div className="uu-card overflow-hidden">
              <SettingCardRow icon={<Globe size={16} />} label="代理设置">
                <Select
                  className="w-40"
                  value={currentProxyLabel}
                  options={[
                    { value: "不使用代理", label: "不使用代理" },
                    { value: "HTTP", label: "HTTP 代理" },
                    { value: "SOCKS5", label: "SOCKS5 代理" },
                  ]}
                  onChange={(e) => {
                    const nextProto: ProxyProtocol =
                      e.target.value === "HTTP"
                        ? "http"
                        : e.target.value === "SOCKS5"
                          ? "socks5"
                          : "none";
                    setProxyCheckMsg("");
                    void patchPrefs({ proxy_protocol: nextProto });
                  }}
                />
              </SettingCardRow>
              {currentProxyLabel !== "不使用代理" && (
                <div className="pl-[54px] pr-5 py-3.5 border-t border-[#eef0f4] flex flex-col gap-2.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <Input
                      aria-label="代理服务器地址"
                      value={proxyHostDraft}
                      onChange={(e) => setProxyHostDraft(e.target.value)}
                      placeholder="代理地址 (如 127.0.0.1)"
                      className="flex-1 min-w-[160px]"
                    />
                    <Input
                      aria-label="代理端口"
                      value={proxyPortDraft}
                      onChange={(e) => setProxyPortDraft(e.target.value)}
                      placeholder="端口"
                      className="w-28"
                    />
                    <Button size="sm" variant="primary" onClick={() => void handleSaveProxy()}>
                      保存
                    </Button>
                  </div>
                  {proxyCheckMsg && <p className="error text-[12px]">{proxyCheckMsg}</p>}
                </div>
              )}
            </div>

            <div className="uu-card overflow-hidden">
              <SettingCardRow
                icon={<Server size={16} />}
                label="控制服务器地址"
                subtitle="纯局域网直连无需配置；跨网同步可填写自建地址"
              >
                <button
                  type="button"
                  className="link text-[12.5px]"
                  onClick={() => {
                    setServerDraft(DEFAULT_SERVER_URL);
                    void ui.updateServerUrl(DEFAULT_SERVER_URL);
                  }}
                >
                  恢复默认
                </button>
              </SettingCardRow>
              <div className="pl-[54px] pr-5 py-3.5 border-t border-[#eef0f4] flex items-center gap-2.5">
                <Input
                  aria-label="控制服务器地址"
                  value={serverDraft}
                  onChange={(e) => setServerDraft(e.target.value)}
                  placeholder={DEFAULT_SERVER_URL}
                  spellCheck={false}
                />
                <Button
                  size="sm"
                  variant="primary"
                  disabled={
                    savingServer ||
                    !serverDraft.trim() ||
                    serverDraft.trim() === store.auth.server_url
                  }
                  loading={savingServer}
                  onClick={() => void handleSaveServerUrl()}
                >
                  应用
                </Button>
              </div>
            </div>
          </>
        )}
      </motion.div>

      <Sheet
        title={lockSheet === "set" ? "设置客户端锁定密码" : "验证密码以关闭客户端锁定"}
        open={!!lockSheet}
        close={() => setLockSheet(null)}
      >
        <form className="form" onSubmit={(e) => void handleLockSheetSubmit(e)}>
          <label>
            {lockSheet === "set" ? "新锁定密码（4 至 32 位）" : "请输入当前锁定密码"}
            <Input
              type="password"
              autoFocus
              maxLength={32}
              value={lockPassDraft}
              onChange={(e) => {
                setLockPassDraft(e.target.value);
                setLockError("");
              }}
              placeholder={lockSheet === "set" ? "输入至少 4 位密码" : "当前锁定密码"}
            />
          </label>
          {lockSheet === "set" && (
            <label>
              确认新密码
              <Input
                type="password"
                maxLength={32}
                value={lockConfirmDraft}
                onChange={(e) => {
                  setLockConfirmDraft(e.target.value);
                  setLockError("");
                }}
                placeholder="再次输入密码"
              />
            </label>
          )}
          {lockError && (
            <p role="alert" className="error">
              {lockError}
            </p>
          )}
          <Button
            type="submit"
            variant={lockSheet === "clear" ? "destructive" : "primary"}
            disabled={
              lockSubmitting ||
              (lockSheet === "set"
                ? lockPassDraft.trim().length < 4 || lockConfirmDraft !== lockPassDraft
                : !lockPassDraft)
            }
            loading={lockSubmitting}
            loadingText="提交中…"
          >
            {lockSheet === "set" ? "启用锁定密码" : "确认关闭锁定"}
          </Button>
        </form>
      </Sheet>
    </div>
  );
}

/** Admin Surface ⑤: Real Login / Register / QR Login / Logout Account Page */
export function LoginAccountPage({ nav }: { nav: AppNavActions }) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const { showToast } = useToast();

  const [tab, setTab] = useState<"账号登录" | "扫码登录">("账号登录");
  const [authAction, setAuthAction] = useState<"login" | "register">("login");
  const [account, setAccount] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [notice, setNotice] = useState("");
  const [noticeTone, setNoticeTone] = useState<"info" | "error">("info");

  const [serverOpen, setServerOpen] = useState(false);
  const [serverDraft, setServerDraft] = useState(store.auth.server_url || DEFAULT_SERVER_URL);
  const [savingServer, setSavingServer] = useState(false);

  const [qrSession, setQrSession] = useState<QrSessionCreateResponse | null>(null);
  const [qrStatus, setQrStatus] = useState<QrSessionState>("pending");
  const [qrLoading, setQrLoading] = useState(false);

  const qrSeqRef = useRef(0);

  useEffect(() => {
    setServerDraft(store.auth.server_url || DEFAULT_SERVER_URL);
  }, [store.auth.server_url]);

  const loadQrSession = useCallback(async () => {
    const seq = ++qrSeqRef.current;
    setQrLoading(true);
    setNotice("");
    try {
      const created = await createQrLogin();
      if (seq !== qrSeqRef.current) return;
      setQrSession(created);
      setQrStatus("pending");
    } catch (err) {
      if (seq !== qrSeqRef.current) return;
      setQrSession(null);
      setNoticeTone("error");
      setNotice(err instanceof Error ? err.message : "无法获取扫码会话，请检查控制服务器地址");
    } finally {
      if (seq === qrSeqRef.current) {
        setQrLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (store.auth.authenticated || tab !== "扫码登录") {
      qrSeqRef.current += 1;
      return;
    }
    void loadQrSession();
  }, [store.auth.authenticated, tab, store.auth.server_url, loadQrSession]);

  const activeQrId = qrSession?.qr_id ?? null;

  useEffect(() => {
    if (store.auth.authenticated || tab !== "扫码登录" || !activeQrId || qrStatus !== "pending") {
      return;
    }

    let cancelled = false;
    let inFlight = false;
    const timer = window.setInterval(async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const res = await pollQrLogin(activeQrId);
        if (cancelled) return;
        setQrStatus(res.status);
        if (res.status === "confirmed") {
          window.clearInterval(timer);
          await ui.syncAuthAndHydrate();
          showToast(
            res.auth
              ? `扫码登录成功，欢迎 ${res.auth.user.display_name || res.auth.user.account}`
              : "扫码登录成功",
            { type: "success" }
          );
          nav.navigate({ kind: "all-devices" });
        } else if (res.status === "expired") {
          window.clearInterval(timer);
          setNoticeTone("info");
          setNotice("二维码已过期，点击刷新重新生成");
        }
      } catch {
        // Keep polling on transient network blips
      } finally {
        inFlight = false;
      }
    }, 2000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [store.auth.authenticated, tab, activeQrId, qrStatus, ui, showToast, nav]);

  const qrSvg = useMemo(
    () => (qrSession ? buildQrSvgPath(qrSession.qr_payload) : null),
    [qrSession]
  );

  const handleAccountSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const cleanAccount = account.trim();
    if (!cleanAccount || !password || submitting) {
      setNoticeTone("error");
      setNotice("请输入手机号或邮箱以及密码");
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
          ? await registerAccount(cleanAccount, password, displayName.trim() || undefined)
          : await loginAccount(cleanAccount, password);
      await ui.syncAuthAndHydrate();
      showToast(
        authAction === "register"
          ? `账号注册成功，欢迎 ${auth.user.display_name || auth.user.account}`
          : `登录成功，欢迎 ${auth.user.display_name || auth.user.account}`,
        { type: "success" }
      );
      setPassword("");
      nav.navigate({ kind: "all-devices" });
    } catch (err) {
      setNoticeTone("error");
      setNotice(
        err instanceof Error
          ? err.message
          : authAction === "register"
            ? "注册失败，请检查账号信息与服务器状态"
            : "登录失败，请检查账号密码或控制服务器状态"
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logoutAccount();
      await ui.syncAuthAndHydrate();
      showToast("已退出当前账号登录", { type: "info" });
    } catch (err) {
      showToast(err instanceof Error ? err.message : "退出登录失败", { type: "error" });
    } finally {
      setLoggingOut(false);
    }
  };

  const handleSaveServer = async () => {
    const trimmed = serverDraft.trim();
    if (!trimmed || savingServer) return;
    setSavingServer(true);
    try {
      await ui.updateServerUrl(trimmed);
      setServerOpen(false);
      setNoticeTone("info");
      setNotice(`已切换控制服务器：${trimmed}`);
    } catch (err) {
      setNoticeTone("error");
      setNotice(err instanceof Error ? err.message : "服务器地址无效");
    } finally {
      setSavingServer(false);
    }
  };

  const connLabel =
    store.auth.connection_state === "connected"
      ? "已连接控制服务器"
      : store.auth.connection_state === "connecting"
        ? "正在连接控制服务器…"
        : store.auth.connection_state === "reconnecting"
          ? "正在重连控制服务器…"
          : "未连接控制服务器";

  return (
    <div className="uu-page max-w-[440px] mx-auto pt-10">
      <div className="uu-card p-7 flex flex-col items-center gap-4">
        <Mark />
        <h1 className="uu-page-title text-[20px] font-bold text-[#1f2329]">
          {store.auth.authenticated
            ? "瞬连账号"
            : authAction === "register" && tab === "账号登录"
              ? "注册瞬连账号"
              : "瞬连 LinkPulse"}
        </h1>

        {store.auth.authenticated && store.auth.user ? (
          <div className="form w-full">
            <div className="grouped">
              <div className="between">
                昵称 <b>{store.auth.user.display_name || "未设置"}</b>
              </div>
              <div className="between">
                账号 <span className="mono">{store.auth.user.account}</span>
              </div>
              <div className="between">
                连接状态
                <Badge
                  variant={store.auth.connection_state === "connected" ? "success" : "secondary"}
                >
                  {connLabel}
                </Badge>
              </div>
              <div className="between">
                控制服务器{" "}
                <span className="mono truncate max-w-[170px]">{store.auth.server_url}</span>
              </div>
            </div>
            <Button variant="primary" onClick={() => nav.navigate({ kind: "all-devices" })}>
              返回全部设备
            </Button>
            <Button
              variant="destructive"
              loading={loggingOut}
              loadingText="正在退出…"
              onClick={() => void handleLogout()}
            >
              <LogOut size={15} />
              退出登录
            </Button>
          </div>
        ) : (
          <>
            <p className="text-[12.5px] text-[#8f959e] text-center">
              登录后可跨网同步设备与收藏列表
            </p>

            <button
              type="button"
              className="link text-xs"
              onClick={() => setServerOpen((v) => !v)}
            >
              <Server size={13} />
              控制服务器：{store.auth.server_url || DEFAULT_SERVER_URL}
            </button>

            {serverOpen && (
              <div className="w-full flex items-center gap-2">
                <Input
                  value={serverDraft}
                  onChange={(e) => setServerDraft(e.target.value)}
                  placeholder={DEFAULT_SERVER_URL}
                  spellCheck={false}
                />
                <Button
                  size="sm"
                  variant="primary"
                  loading={savingServer}
                  onClick={() => void handleSaveServer()}
                >
                  保存
                </Button>
              </div>
            )}

            <div className="uu-tabs w-full flex items-center justify-center gap-8 border-b border-[#eef0f4]">
              {(["账号登录", "扫码登录"] as const).map((item) => {
                const active = tab === item;
                return (
                  <button
                    key={item}
                    type="button"
                    aria-pressed={active}
                    onClick={() => {
                      setTab(item);
                      setNotice("");
                    }}
                    className={`uu-tab pb-2.5 text-[14px] relative ${
                      active
                        ? "uu-tab-active text-[#1f2329] font-medium"
                        : "text-[#555c68] hover:text-[#1f2329]"
                    }`}
                  >
                    {item}
                    {active && (
                      <span className="absolute left-1/2 -translate-x-1/2 bottom-0 w-5 h-[2px] rounded-full bg-[#266eff]" />
                    )}
                  </button>
                );
              })}
            </div>

            <motion.div
              className="w-full"
              key={`${tab}-${authAction}`}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.14 }}
            >
              {tab === "账号登录" ? (
                <form className="form" onSubmit={(e) => void handleAccountSubmit(e)}>
                  <Input
                    required
                    value={account}
                    placeholder="手机号或邮箱"
                    maxLength={72}
                    autoComplete="username"
                    onChange={(e) => {
                      setAccount(e.target.value);
                      setNotice("");
                    }}
                  />
                  {authAction === "register" && (
                    <Input
                      value={displayName}
                      placeholder="昵称（选填）"
                      maxLength={36}
                      autoComplete="name"
                      onChange={(e) => setDisplayName(e.target.value)}
                    />
                  )}
                  <div className="relative flex items-center">
                    <Input
                      required
                      type={showPassword ? "text" : "password"}
                      value={password}
                      placeholder={authAction === "register" ? "设置密码（至少 6 位）" : "密码"}
                      minLength={authAction === "register" ? 6 : undefined}
                      autoComplete={
                        authAction === "register" ? "new-password" : "current-password"
                      }
                      onChange={(e) => {
                        setPassword(e.target.value);
                        setNotice("");
                      }}
                    />
                    <button
                      type="button"
                      aria-label={showPassword ? "隐藏密码" : "显示密码"}
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 meta"
                    >
                      {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                  <Button
                    type="submit"
                    variant="primary"
                    disabled={!account.trim() || !password || submitting}
                    loading={submitting}
                    loadingText={authAction === "register" ? "注册中…" : "登录中…"}
                  >
                    {authAction === "register" ? "注册并登录" : "登录"}
                  </Button>
                  <div className="between pt-1">
                    <button
                      type="button"
                      className="meta"
                      onClick={() => {
                        setNoticeTone("info");
                        setNotice("自建 Control Server 请联系管理员重置账号密码");
                      }}
                    >
                      忘记密码
                    </button>
                    <button
                      type="button"
                      className="link"
                      onClick={() => {
                        setAuthAction((prev) => (prev === "login" ? "register" : "login"));
                        setNotice("");
                      }}
                    >
                      {authAction === "login" ? "没有账号？注册账号" : "已有账号？返回登录"}
                    </button>
                  </div>
                </form>
              ) : (
                <div className="form items-center">
                  <div className="relative w-44 h-44 p-2 rounded-[8px] border border-[#e5e7ec] flex items-center justify-center bg-white">
                    {qrSvg ? (
                      <svg
                        viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                        className={`w-full h-full transition-opacity ${
                          qrLoading || qrStatus === "expired" ? "opacity-30" : "opacity-100"
                        }`}
                        fill="#1f2329"
                        aria-label="登录二维码"
                        shapeRendering="crispEdges"
                      >
                        <path d={qrSvg.path} />
                      </svg>
                    ) : (
                      <span className="meta text-center px-2">
                        {qrLoading ? "正在生成…" : "未连接服务器"}
                      </span>
                    )}
                    {qrStatus === "expired" && (
                      <button
                        type="button"
                        onClick={() => void loadQrSession()}
                        className="absolute inset-0 flex items-center justify-center bg-white/90 font-medium text-[#266eff]"
                      >
                        已过期 · 点击刷新
                      </button>
                    )}
                  </div>
                  <p className="meta text-center">
                    {qrLoading
                      ? "正在向控制服务器申请扫码会话…"
                      : qrSession
                        ? "使用已登录的手机端瞬连扫码确认登录"
                        : "请先确认上方控制服务器地址可访问"}
                  </p>
                  <button
                    type="button"
                    className="link"
                    disabled={qrLoading}
                    onClick={() => void loadQrSession()}
                  >
                    <RefreshCw size={14} />
                    刷新二维码
                  </button>
                </div>
              )}
            </motion.div>

            {notice && (
              <p
                role={noticeTone === "error" ? "alert" : "status"}
                className={
                  noticeTone === "error"
                    ? "error text-center text-xs break-words"
                    : "meta text-center text-xs break-words"
                }
              >
                {notice}
              </p>
            )}

            <button
              type="button"
              className="link text-[13px]"
              onClick={() => nav.navigate({ kind: "all-devices" })}
            >
              仅使用局域网
            </button>
          </>
        )}
      </div>
    </div>
  );
}
