import { useEffect, useMemo, useState } from "react";
import {
  Badge,
  Button,
  Card,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Input,
  Switch,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@pikoloo/darwin-ui";
import { motion } from "motion/react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Eye,
  FolderSync,
  Info,
  Lock,
  Monitor,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  Settings,
  ShieldCheck,
  Star,
  StarOff,
  Terminal,
} from "lucide-react";
import { negotiateStreamConfig, readLocalDisplayMetrics } from "../../lib/streamNegotiation";
import type { DeviceInfo, PartnerFavorite } from "../../types";
import { DesktopScene } from "../DesktopScene";
import {
  ActiveNativeSessionBar,
  CopyButton,
  deriveTargetHostCapabilities,
  formatId,
  formatTrustOrigin,
  HostDegradationBanner,
  HostDiagnosticsPanel,
  IconButton,
  isHostControllerOnly,
  OsTile,
  PRESET_TO_QUALITY_LABEL,
  qualities,
  QUALITY_LABEL_TO_PRESET,
  Segment,
  Sheet,
  shortSpki,
  Status,
  TccPermissionsCard,
  useDesktopUi,
} from "../OsIcon";
import { capabilitiesGate, useDesktopStore } from "../store";
import type { AppNavActions, MockDevice, MockOs } from "../types";

type DetailProps = { nav: AppNavActions; device?: MockDevice };

function DeviceInfoSheetContent({
  device: d,
  raw,
  originalName,
}: {
  device: MockDevice;
  raw?: DeviceInfo;
  originalName?: string;
}) {
  const spki = shortSpki(raw?.spki_sha256);
  return (
    <div className="grouped">
      <div className="between">
        设备 ID
        <span className="mono inline-flex items-center">
          {d.deviceCode}
          <CopyButton text={d.deviceCode} />
        </span>
      </div>
      {originalName && originalName !== d.name && (
        <div className="between">
          设备原名 <span>{originalName}</span>
        </div>
      )}
      <div className="between">
        系统版本 <span>{d.systemVersion}</span>
      </div>
      <div className="between">
        显示器 <span>{raw?.display_label || d.resolution}</span>
      </div>
      {raw?.codec_label && (
        <div className="between">
          视频编解码 <span>{raw.codec_label}</span>
        </div>
      )}
      <div className="between">
        局域网 IP <span className="mono">{d.ip}</span>
      </div>
      {raw?.mac_address && (
        <div className="between">
          MAC 地址 <span className="mono">{raw.mac_address}</span>
        </div>
      )}
      {spki && (
        <div className="between">
          证书指纹 (SPKI) <span className="mono">{spki}</span>
        </div>
      )}
      <div className="between">
        信任来源
        <span>{raw?.is_trusted ? formatTrustOrigin(raw.trust_origin) : "尚未固定信任"}</span>
      </div>
      {raw && raw.candidates.length > 0 && (
        <div className="px-4 py-3 flex flex-col gap-1.5">
          <small>候选连接地址</small>
          {raw.candidates.map((c) => (
            <div key={`${c.type}-${c.addr}`} className="between">
              <small>{c.type}</small>
              <span className="mono">{c.addr}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function GatedActionButton({
  enabled,
  reason,
  onClick,
  children,
}: {
  enabled: boolean;
  reason: string | null;
  onClick: () => void;
  children: React.ReactNode;
}) {
  const btn = (
    <button
      type="button"
      disabled={!enabled}
      title={enabled ? undefined : reason ?? "当前不可用"}
      onClick={() => {
        if (enabled) onClick();
      }}
    >
      {children}
      {!enabled && <Lock size={12} className="opacity-65 shrink-0" />}
    </button>
  );

  if (enabled || !reason) return btn;

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="w-full block">{btn}</span>
      </TooltipTrigger>
      <TooltipContent glass>{reason}</TooltipContent>
    </Tooltip>
  );
}

export function DeviceDetailPage({ device: d, nav }: DetailProps) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [sheet, setSheet] = useState<"info" | "edit" | null>(null);
  const [remarkDraft, setRemarkDraft] = useState("");
  const [savingRemark, setSavingRemark] = useState(false);
  const [waking, setWaking] = useState(false);
  const [togglingHost, setTogglingHost] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    setSheet(null);
  }, [d?.id]);

  const rawDevice = d ? ui.getRawDevice(d.id) : undefined;
  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const allowRemoteOn = hostStatus?.allow_remote ?? store.localHost.allow_remote;

  const targetCaps = useMemo(
    () => deriveTargetHostCapabilities(rawDevice, store, hostStatus),
    [rawDevice, store, hostStatus]
  );
  const targetGrant =
    d && store.activeGrant?.target_device_id === d.id ? store.activeGrant : null;
  const gates = useMemo(
    () => capabilitiesGate(targetCaps, targetGrant),
    [targetCaps, targetGrant]
  );

  const negotiated = useMemo(
    () => negotiateStreamConfig(ui.qualityPresetState, rawDevice, readLocalDisplayMetrics()),
    [ui.qualityPresetState, rawDevice]
  );

  if (!d) {
    return (
      <div className="page detail">
        <ActiveNativeSessionBar />
        <HostDegradationBanner
          onOpenSecuritySettings={() => nav.navigate({ kind: "settings", tab: "security" })}
        />
        <Card className="p-8 flex flex-col items-center text-center gap-4">
          <Monitor size={36} style={{ color: "var(--blue)" }} />
          <div>
            <h1 className="mb-1">尚未发现可连接设备</h1>
            <p className="meta">
              瞬连会自动发现同一局域网下的在线主机，你也可以通过 IP + 6 位信任码手动配对，或登录账号跨网同步设备。
            </p>
          </div>
          <div className="flex flex-wrap gap-2 justify-center">
            <Button
              variant="primary"
              onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
            >
              <QrCode size={15} />
              添加设备 / 信任码
            </Button>
            <Button
              variant="secondary"
              loading={refreshing}
              loadingText="扫描中…"
              onClick={async () => {
                setRefreshing(true);
                try {
                  await ui.refreshDevicesList();
                } finally {
                  setRefreshing(false);
                }
              }}
            >
              <RefreshCw size={15} />
              刷新发现
            </Button>
            <Button variant="secondary" onClick={() => nav.navigate({ kind: "login" })}>
              登录同步账号
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  const existingRemark = ui.remarksState[d.id] ?? "";
  const isFavorited = ui.favoritesState.some((f) => f.device_id === d.id);
  const qualityLabel = PRESET_TO_QUALITY_LABEL[ui.qualityPresetState];
  const virtualDisplayChecked = gates.virtualDisplay.enabled && ui.preferVirtualDisplay;

  const disabledToolReasons = [
    !gates.fileTransfer.enabled ? `文件传输：${gates.fileTransfer.reason}` : null,
    !gates.terminal.enabled ? `远端终端：${gates.terminal.reason}` : null,
    !gates.portMapping.enabled ? `端口映射：${gates.portMapping.reason}` : null,
  ].filter((x): x is string => Boolean(x));

  const openRemarkEdit = () => {
    setRemarkDraft(existingRemark || d.name);
    setSheet("edit");
  };

  const handleSaveRemark = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = remarkDraft.trim();
    if (!trimmed || savingRemark) return;
    setSavingRemark(true);
    try {
      await ui.saveDeviceRemark(d.id, trimmed);
      setSheet(null);
    } catch {
      // Real backend error already surfaced in toast
    } finally {
      setSavingRemark(false);
    }
  };

  const handleClearRemark = async () => {
    if (savingRemark) return;
    setSavingRemark(true);
    try {
      await ui.clearDeviceRemark(d.id);
      setSheet(null);
    } catch {
      // Real backend error already surfaced in toast
    } finally {
      setSavingRemark(false);
    }
  };

  const handleWake = async () => {
    if (waking) return;
    setWaking(true);
    try {
      await ui.wakeDevice(d.id);
    } catch {
      // Real backend error already surfaced in toast
    } finally {
      setWaking(false);
    }
  };

  const handleToggleFavorite = async () => {
    try {
      if (isFavorited) {
        await ui.removePartnerFavorite(d.id);
      } else {
        await ui.addPartnerFavorite({
          device_id: d.id,
          nine_digit_code: /^\d{9}$/.test(d.deviceCode.replace(/\D/g, ""))
            ? d.deviceCode.replace(/\D/g, "")
            : null,
          name: rawDevice?.name || d.name,
          remark: existingRemark || null,
          os: d.os,
          spki_sha256: rawDevice?.spki_sha256 ?? null,
        });
      }
    } catch {
      // Toast surfaced inside context action
    }
  };

  const tool = (kind: "file-transfer" | "port-forwarding" | "terminal") =>
    nav.navigate({ kind, deviceId: d.id });

  const wolMatchesDevice = store.lastWolEvent?.target_device_id === d.id;

  return (
    <div className="page detail">
      <ActiveNativeSessionBar />
      <HostDegradationBanner
        onOpenSecuritySettings={() => nav.navigate({ kind: "settings", tab: "security" })}
      />

      <div className="device-heading">
        <OsTile size="lg" os={d.os} online={d.online} />
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="truncate" title={d.name}>
              {d.name}
            </h1>
            <Status online={d.online} label={d.isLocal ? "本机" : undefined} />
            {rawDevice?.is_trusted && <Badge variant="success">已固定信任</Badge>}
          </div>
          <p>
            {d.systemVersion}　·　{rawDevice?.display_label || d.resolution}
            {rawDevice?.connection_label && d.online ? `　·　${rawDevice.connection_label}` : ""}
          </p>
        </div>
        <div className="ml-auto flex items-center shrink-0 gap-1">
          <span className="meta">设备 ID</span>
          <span className="mono">{d.deviceCode}</span>
          <CopyButton text={d.deviceCode} />
          <IconButton icon={Pencil} title="编辑设备备注" onClick={openRemarkEdit} />
        </div>
      </div>

      <Card className="screen-card">
        <div className={d.online ? "screen" : "screen asleep"}>
          <DesktopScene os={d.os} />
          {d.online ? (
            d.isLocal ? (
              <div className="flex flex-wrap items-center gap-3 relative z-10">
                <motion.button
                  type="button"
                  className="enter"
                  whileTap={{ scale: 0.96 }}
                  whileHover={{ scale: 1.03 }}
                  onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
                >
                  <QrCode size={18} />
                  本机局域网配对码
                  <ArrowRight size={16} />
                </motion.button>
                <motion.button
                  type="button"
                  className="enter"
                  whileTap={{ scale: 0.96 }}
                  whileHover={{ scale: 1.03 }}
                  onClick={() => nav.navigate({ kind: "start-assist" })}
                >
                  <Monitor size={18} />
                  远程协助
                </motion.button>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-2 relative z-10">
                <motion.button
                  type="button"
                  className="enter"
                  disabled={!gates.remoteDesktop.enabled}
                  title={gates.remoteDesktop.reason ?? "启动原生 GPU 远程桌面窗口"}
                  whileTap={gates.remoteDesktop.enabled ? { scale: 0.96 } : undefined}
                  whileHover={gates.remoteDesktop.enabled ? { scale: 1.035 } : undefined}
                  onClick={() => void ui.connectToDevice(d.id, { viewOnly: false })}
                >
                  <Monitor size={18} />
                  {gates.remoteDesktop.enabled ? "进入桌面" : "桌面控制不可用"}
                  {gates.remoteDesktop.enabled ? <ArrowRight size={16} /> : <Lock size={15} />}
                </motion.button>
                {!gates.remoteDesktop.enabled && gates.remoteDesktop.reason && (
                  <span
                    className="px-3 py-1 rounded-full text-xs glass"
                    role="status"
                  >
                    {gates.remoteDesktop.reason}
                  </span>
                )}
              </div>
            )
          ) : (
            <div className="wake">
              <b>设备离线</b>
              <span>
                {d.lastSeen}
                {rawDevice?.mac_address ? `　·　MAC ${rawDevice.mac_address}` : ""}
              </span>
              <Button
                variant="primary"
                loading={waking}
                loadingText="正在发送唤醒包…"
                onClick={() => void handleWake()}
              >
                <Power size={16} />
                局域网唤醒开机
              </Button>
              {wolMatchesDevice && store.lastWolEvent && (
                <small style={{ color: "#d6f5e3" }}>
                  已向 {store.lastWolEvent.mac_address} 广播唤醒魔术包
                </small>
              )}
            </div>
          )}
        </div>

        {d.online && !d.isLocal && (
          <>
            <div className="action-strip">
              <GatedActionButton
                enabled={gates.fileTransfer.enabled}
                reason={gates.fileTransfer.reason}
                onClick={() => tool("file-transfer")}
              >
                <FolderSync />
                文件传输
              </GatedActionButton>
              <GatedActionButton
                enabled={gates.viewOnly.enabled}
                reason={gates.viewOnly.reason}
                onClick={() => void ui.connectToDevice(d.id, { viewOnly: true })}
              >
                <Eye />
                观看模式
              </GatedActionButton>
              <GatedActionButton
                enabled={gates.terminal.enabled}
                reason={gates.terminal.reason}
                onClick={() => tool("terminal")}
              >
                <Terminal />
                终端
              </GatedActionButton>
              <GatedActionButton
                enabled={gates.portMapping.enabled}
                reason={gates.portMapping.reason}
                onClick={() => tool("port-forwarding")}
              >
                <Network />
                端口映射
              </GatedActionButton>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <button type="button">
                    <MoreHorizontal />
                    更多
                  </button>
                </DropdownMenuTrigger>
                <DropdownMenuContent glass align="end">
                  <DropdownMenuItem onSelect={openRemarkEdit}>
                    <Pencil size={15} />
                    编辑备注
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => void handleToggleFavorite()}>
                    {isFavorited ? <StarOff size={15} /> : <Star size={15} />}
                    {isFavorited ? "取消收藏伙伴" : "收藏为常用伙伴"}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => ui.openLanPairModal("redeem", d.ip !== "—" ? d.ip : undefined)}>
                    <QrCode size={15} />
                    使用信任码固定配对
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => setSheet("info")}>
                    <Info size={15} />
                    设备信息
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => nav.navigate({ kind: "settings" })}>
                    <Settings size={15} />
                    偏好设置
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
            {disabledToolReasons.length > 0 && (
              <div
                className="px-4 py-2 border-t flex items-center gap-2 meta"
                style={{ borderColor: "var(--line)", background: "var(--tint)" }}
              >
                <Lock size={13} className="shrink-0" />
                <span className="truncate" title={disabledToolReasons.join("；")}>
                  能力门控：{disabledToolReasons[0]}
                </span>
              </div>
            )}
          </>
        )}
      </Card>

      {!d.online ? (
        <section className="mt-5">
          <div className="section-line">
            <h2>离线连接与唤醒信息</h2>
            <small>来自最近一次发现或信任记录</small>
          </div>
          <DeviceInfoSheetContent device={d} raw={rawDevice} originalName={rawDevice?.name} />
        </section>
      ) : d.isLocal ? (
        <div className="flex flex-col gap-4 mt-5">
          <div className="between pref-line" style={{ marginTop: 0 }}>
            <span>
              <ShieldCheck />
              {controllerOnly
                ? "本机当前处于「仅主控模式」，暂不支持开启被控"
                : "本机允许被远程"}
            </span>
            <Switch
              checked={allowRemoteOn}
              disabled={controllerOnly || togglingHost}
              onChange={async (checked) => {
                setTogglingHost(true);
                try {
                  await ui.toggleAllowRemote(checked);
                } catch {
                  // Toast surfaced in toggleAllowRemote
                } finally {
                  setTogglingHost(false);
                }
              }}
            />
          </div>
          <section>
            <div className="section-line" style={{ marginTop: 4 }}>
              <h2>本机被控运行态诊断</h2>
            </div>
            <HostDiagnosticsPanel />
          </section>
          <section>
            <div className="section-line" style={{ marginTop: 4 }}>
              <h2>系统权限引导（macOS TCC / P1 → P0）</h2>
            </div>
            <TccPermissionsCard />
          </section>
        </div>
      ) : (
        <div className="pref-line flex-wrap gap-3">
          <span>
            画质预设
            <Segment
              items={qualities}
              value={qualityLabel}
              onChange={(label) => void ui.selectQualityPreset(QUALITY_LABEL_TO_PRESET[label])}
            />
            <small className="mono">
              {negotiated.width}×{negotiated.height} · {negotiated.fps} FPS
            </small>
          </span>
          <Tooltip>
            <TooltipTrigger asChild>
              <span>
                虚拟屏
                <Switch
                  aria-label="虚拟屏"
                  checked={virtualDisplayChecked}
                  disabled={!gates.virtualDisplay.enabled}
                  onChange={(checked) => ui.setPreferVirtualDisplay(checked)}
                />
                {!gates.virtualDisplay.enabled && (
                  <small className="ml-1">{gates.virtualDisplay.reason}</small>
                )}
              </span>
            </TooltipTrigger>
            {!gates.virtualDisplay.enabled && gates.virtualDisplay.reason && (
              <TooltipContent glass>{gates.virtualDisplay.reason}</TooltipContent>
            )}
          </Tooltip>
          <button type="button" className="link" onClick={() => setSheet("info")}>
            设备信息
            <ChevronRight size={14} />
          </button>
        </div>
      )}

      <div className="footnote">
        <Network size={14} />
        局域网　{d.ip}
        {rawDevice?.codec_label ? `　·　${rawDevice.codec_label}` : ""}
        <span className="ml-auto" />
        {d.online ? (
          <>
            <ShieldCheck size={14} />
            TLS 1.3 · SPKI 指纹固定
          </>
        ) : (
          <button type="button" className="link" onClick={() => setSheet("info")}>
            设备信息
          </button>
        )}
      </div>

      <Sheet
        title={sheet === "edit" ? "编辑设备备注" : "设备信息"}
        open={!!sheet}
        close={() => setSheet(null)}
      >
        {sheet === "edit" ? (
          <form className="form" onSubmit={(e) => void handleSaveRemark(e)}>
            <label>
              备注名称
              <Input
                value={remarkDraft}
                maxLength={32}
                onChange={(e) => setRemarkDraft(e.target.value)}
                autoFocus
                placeholder={rawDevice?.name || d.name}
              />
            </label>
            <div className="flex gap-2">
              <Button
                variant="primary"
                type="submit"
                disabled={!remarkDraft.trim() || savingRemark}
                loading={savingRemark}
                loadingText="保存中…"
                className="flex-1"
              >
                保存备注
              </Button>
              {existingRemark && (
                <Button
                  variant="secondary"
                  type="button"
                  disabled={savingRemark}
                  onClick={() => void handleClearRemark()}
                >
                  清除备注
                </Button>
              )}
            </div>
          </form>
        ) : (
          <DeviceInfoSheetContent device={d} raw={rawDevice} originalName={rawDevice?.name} />
        )}
      </Sheet>
    </div>
  );
}

export function AllDevicesPage({ nav }: { nav: AppNavActions }) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [info, setInfo] = useState<MockDevice>();
  const [refreshing, setRefreshing] = useState(false);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const computers = nav.devices.filter((d) => d.category === "computer");
  const mobiles = nav.devices.filter((d) => d.category === "mobile");

  const handleRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await ui.refreshDevicesList();
    } catch {
      // Toast surfaced inside refreshDevicesList
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="page">
      <ActiveNativeSessionBar />
      <HostDegradationBanner
        onOpenSecuritySettings={() => nav.navigate({ kind: "settings", tab: "security" })}
      />

      <div className="between flex-wrap gap-2">
        <h1>我的设备</h1>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            loading={refreshing}
            loadingText="刷新中…"
            onClick={() => void handleRefresh()}
          >
            <RefreshCw size={14} />
            刷新
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
          >
            <QrCode size={14} />
            添加设备 / 信任码
          </Button>
        </div>
      </div>

      <p className="meta mt-2">
        {store.auth.authenticated
          ? `同账号与局域网设备实时同步 · ${nav.devices.filter((d) => d.online).length} 台在线`
          : `局域网自动发现 · ${nav.devices.filter((d) => d.online).length} 台在线 · 登录账号可跨网同步`}
      </p>

      {nav.devices.length === 0 ? (
        <Card className="p-8 mt-5 flex flex-col items-center text-center gap-3">
          <Monitor size={32} style={{ color: "var(--blue)" }} />
          <b>{store.loading ? "正在扫描局域网设备…" : "暂未发现设备"}</b>
          <p className="meta max-w-md">
            请确保目标设备已启动瞬连并开启「允许本机被远程」，或点击上方「添加设备 / 信任码」直接通过 IP 与 6 位信任码完成局域网配对。
          </p>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" size="sm" onClick={() => ui.openLanPairModal("redeem")}>
              输入 IP 与信任码添加
            </Button>
            <Button variant="secondary" size="sm" onClick={() => nav.navigate({ kind: "login" })}>
              登录账号同步
            </Button>
          </div>
        </Card>
      ) : (
        (
          [
            ["computer", "电脑", computers],
            ...(mobiles.length > 0 ? [["mobile", "手机与平板", mobiles] as const] : []),
          ] as const
        ).map(([type, label, list]) => (
          <details open className="device-list" key={type}>
            <summary>
              <ChevronDown size={14} />
              {label}　{list.length}
            </summary>
            <div className="grouped">
              {list.map((d) => {
                const raw = ui.getRawDevice(d.id);
                return (
                  <div key={d.id} className="list-row">
                    <button
                      type="button"
                      className="row-main"
                      onClick={() =>
                        type === "computer"
                          ? nav.navigate({ kind: "device", deviceId: d.id })
                          : setInfo(d)
                      }
                    >
                      <OsTile os={d.os} tablet={d.name.includes("iPad")} online={d.online} />
                      <span className="row-label">
                        <b className="flex items-center gap-2">
                          <span className="truncate">{d.name}</span>
                          {raw?.is_trusted && <Badge variant="success">已信任</Badge>}
                        </b>
                        <small>
                          {d.systemVersion}
                          {d.isLocal ? " · 本机" : ""}
                          {raw?.connection_label ? ` · ${raw.connection_label}` : ""}
                        </small>
                      </span>
                      <span className="mono">{d.ip !== "—" ? d.ip : d.deviceCode}</span>
                      <Status online={d.online} label={!d.online ? d.lastSeen : undefined} />
                      <ChevronRight size={15} />
                    </button>
                    <IconButton title={`${d.name} 设备信息`} icon={Info} onClick={() => setInfo(d)} />
                  </div>
                );
              })}
            </div>
          </details>
        ))
      )}

      <Sheet title={info?.name ?? "设备信息"} open={!!info} close={() => setInfo(undefined)}>
        {info && (
          <DeviceInfoSheetContent
            device={info}
            raw={ui.getRawDevice(info.id)}
            originalName={ui.getRawDevice(info.id)?.name}
          />
        )}
      </Sheet>
    </div>
  );
}

export function FavoritesPage({ nav }: { nav: AppNavActions }) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [open, setOpen] = useState(false);
  const [code, setCode] = useState("");
  const [note, setNote] = useState("");
  const [os, setOs] = useState<MockOs>("windows");
  const [submitting, setSubmitting] = useState(false);
  const [removingId, setRemovingId] = useState<string | null>(null);

  const favUnavailable = store.unavailableCommands.includes("favorite_list");
  const cleanDigits = code.replace(/\D/g, "");
  const exists = ui.favoritesState.some(
    (f) =>
      f.device_id === cleanDigits ||
      (f.nine_digit_code && f.nine_digit_code.replace(/\D/g, "") === cleanDigits)
  );
  const selfCode = ui.assistIdentityState?.nine_digit_code?.replace(/\D/g, "");
  const validationError =
    cleanDigits.length === 9 && exists
      ? "已收藏该伙伴设备"
      : cleanDigits.length === 9 && selfCode && cleanDigits === selfCode
        ? "不能收藏本机设备"
        : "";

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (validationError || cleanDigits.length !== 9 || submitting) return;
    setSubmitting(true);
    try {
      await ui.addPartnerFavorite({
        device_id: cleanDigits,
        nine_digit_code: cleanDigits,
        name: note.trim() || `伙伴设备 ${formatId(cleanDigits)}`,
        remark: note.trim() || null,
        os,
      });
      setOpen(false);
    } catch {
      // Real backend error already surfaced in toast
    } finally {
      setSubmitting(false);
    }
  };

  const handleRemove = async (fav: PartnerFavorite) => {
    if (removingId) return;
    setRemovingId(fav.device_id);
    try {
      await ui.removePartnerFavorite(fav.device_id);
    } catch {
      // Toast surfaced inside context
    } finally {
      setRemovingId(null);
    }
  };

  return (
    <div className="page">
      <div className="between mb-5">
        <div>
          <h1>常用伙伴</h1>
          <p className="meta mt-1">保存常联系的协助设备，一键发起远程协助连接</p>
        </div>
        <Button
          size="sm"
          variant="primary"
          disabled={favUnavailable}
          title={favUnavailable ? "收藏伙伴服务当前未启用" : undefined}
          onClick={() => {
            setCode("");
            setNote("");
            setOs("windows");
            setOpen(true);
          }}
        >
          <Plus size={16} />
          添加收藏设备
        </Button>
      </div>

      {favUnavailable && (
        <div
          role="status"
          className="rounded-xl border px-4 py-3 mb-4 meta"
          style={{ borderColor: "var(--line)", background: "var(--paper)" }}
        >
          收藏伙伴服务尚未在当前客户端启用，连接控制服务器并升级后端后即可自动同步收藏列表。
        </div>
      )}

      <div className="grouped">
        {ui.favoritesState.length === 0 && (
          <p className="empty">暂无收藏伙伴，点击右上角「添加收藏设备」或从设备详情中收藏</p>
        )}
        {ui.favoritesState.map((f) => {
          const live = ui.getRawDevice(f.device_id);
          const isOnline = live ? live.status === "online" || live.status === "in_session" : false;
          const displayCode = f.nine_digit_code ? formatId(f.nine_digit_code) : f.device_id;
          return (
            <div key={f.device_id} className="list-row">
              <OsTile os={f.os} online={isOnline || Boolean(f.nine_digit_code)} />
              <div className="row-label">
                <b>{f.remark?.trim() || f.name}</b>
                <span className="mono">
                  {displayCode}
                  <CopyButton text={displayCode} />
                </span>
              </div>
              <Status online={isOnline} label={live ? (isOnline ? "局域网在线" : "离线") : "协助伙伴"} />
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  if (live && isOnline) {
                    nav.navigate({ kind: "device", deviceId: live.device_id });
                  } else {
                    nav.assist(displayCode);
                  }
                }}
              >
                {live && isOnline ? "查看设备" : "远程协助"}
              </Button>
              <IconButton
                title="取消收藏"
                icon={StarOff}
                disabled={removingId === f.device_id}
                onClick={() => void handleRemove(f)}
              />
            </div>
          );
        })}
      </div>

      <Sheet title="添加收藏伙伴" open={open} close={() => setOpen(false)}>
        <form className="form" onSubmit={(e) => void handleAdd(e)}>
          <label>
            9 位协助设备 ID
            <Input
              autoFocus
              value={code}
              inputMode="numeric"
              onChange={(e) => setCode(formatId(e.target.value))}
              placeholder="例如 641 730 578"
            />
          </label>
          {validationError && <p className="error">{validationError}</p>}
          <label>
            备注名称
            <Input
              value={note}
              maxLength={32}
              onChange={(e) => setNote(e.target.value)}
              placeholder="伙伴设备名称（选填）"
            />
          </label>
          <div className="between">
            操作系统
            <Segment
              items={["Windows", "macOS"] as const}
              value={os === "macos" ? "macOS" : "Windows"}
              onChange={(v) => setOs(v === "macOS" ? "macos" : "windows")}
            />
          </div>
          <Button
            type="submit"
            variant="primary"
            disabled={!!validationError || cleanDigits.length !== 9 || submitting}
            loading={submitting}
            loadingText="保存中…"
          >
            确认添加
          </Button>
        </form>
      </Sheet>
    </div>
  );
}
