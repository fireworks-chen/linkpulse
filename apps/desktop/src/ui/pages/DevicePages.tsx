import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Eye,
  FolderSync,
  Info,
  LayoutGrid,
  Monitor,
  MoreHorizontal,
  MoreVertical,
  Network,
  Pencil,
  Plus,
  Power,
  QrCode,
  Radio,
  RefreshCw,
  Settings,
  Star,
  StarOff,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type { DeviceInfo, PartnerFavorite } from "../../types";
import { formatElapsedDuration } from "../HostControlledBar";
import {
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  HardwareDisplayStage,
  Input,
  StatusPill,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  UtilityCard,
} from "../kit";
import {
  CopyButton,
  deriveTargetHostCapabilities,
  formatId,
  formatTrustOrigin,
  inferControllerOs,
  isHostControllerOnly,
  OsTile,
  Segment,
  Sheet,
  shortSpki,
  useDesktopUi,
} from "../OsIcon";
import { capabilitiesGate, desktopStore, useDesktopStore } from "../store";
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
        <span className="lp-mono inline-flex items-center gap-1.5">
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
        局域网 IP <span className="lp-mono">{d.ip}</span>
      </div>
      {raw?.mac_address && (
        <div className="between">
          MAC 地址 <span className="lp-mono">{raw.mac_address}</span>
        </div>
      )}
      {spki && (
        <div className="between">
          证书指纹 (SPKI) <span className="lp-mono">{spki}</span>
        </div>
      )}
      <div className="between">
        信任来源
        <span>{raw?.is_trusted ? formatTrustOrigin(raw.trust_origin) : "尚未固定信任"}</span>
      </div>
      {raw && raw.candidates.length > 0 && (
        <div className="px-4 py-3 flex flex-col gap-1.5">
          <small className="lp-fine">候选连接地址</small>
          {raw.candidates.map((c) => (
            <div key={`${c.type}-${c.addr}`} className="between">
              <small className="lp-fine">{c.type}</small>
              <span className="lp-mono text-[var(--lp-ink)]">{c.addr}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function DockActionCell({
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
      className="lp-strip-item"
    >
      {children}
    </button>
  );

  if (enabled || !reason) return btn;

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="w-full h-full block">{btn}</span>
      </TooltipTrigger>
      <TooltipContent>{reason}</TooltipContent>
    </Tooltip>
  );
}

export function DeviceDetailPage({ device: d, nav }: DetailProps) {
  const store = useDesktopStore();
  const ui = useDesktopUi();
  const [sheet, setSheet] = useState<"info" | "edit" | "tools" | null>(null);
  const [remarkDraft, setRemarkDraft] = useState("");
  const [savingRemark, setSavingRemark] = useState(false);
  const [waking, setWaking] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [stoppingSession, setStoppingSession] = useState(false);
  const [disconnectingHost, setDisconnectingHost] = useState(false);
  const [ctrlExpanded, setCtrlExpanded] = useState(false);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    setSheet(null);
    setCtrlExpanded(false);
  }, [d?.id]);

  const rawDevice = d ? ui.getRawDevice(d.id) : undefined;
  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);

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

  const connectedControllers = useMemo(() => {
    const byUuid = new Map<
      string,
      { uuid: string; name: string; viewOnly: boolean; os: MockOs }
    >();
    for (const peer of ui.hostControlledPeers ?? []) {
      byUuid.set(peer.uuid, {
        uuid: peer.uuid,
        name: peer.name.trim() || "远程控制端",
        viewOnly: Boolean(peer.view_only),
        os: inferControllerOs(peer.name, peer.os),
      });
    }
    for (const client of ui.trustedClientsState) {
      if (!client.connected) continue;
      if (!byUuid.has(client.uuid)) {
        const isViewOnly =
          Boolean(hostStatus?.view_only_enforced) ||
          (!client.permission.input_mouse &&
            !client.permission.input_keyboard &&
            !client.permission.input_touch);
        byUuid.set(client.uuid, {
          uuid: client.uuid,
          name: client.name.trim() || "远程控制端",
          viewOnly: isViewOnly,
          os: inferControllerOs(client.name),
        });
      }
    }
    return Array.from(byUuid.values());
  }, [hostStatus?.view_only_enforced, ui.hostControlledPeers, ui.trustedClientsState]);

  const effectiveActiveHostSessions = Math.max(
    hostStatus?.active_sessions ?? store.localHost.active_sessions ?? 0,
    connectedControllers.length
  );
  const isLocalControlled = Boolean(d?.isLocal && effectiveActiveHostSessions > 0);
  const isSessionActiveForTimer = Boolean(
    d && (store.activeSession?.target_device_id === d.id || isLocalControlled)
  );

  useEffect(() => {
    if (!isSessionActiveForTimer) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [isSessionActiveForTimer]);

  if (!d) {
    return (
      <div className="lp-page">
        <UtilityCard className="p-12 flex flex-col items-center text-center gap-4">
          <span className="w-12 h-12 rounded-full bg-[var(--lp-parchment)] text-[var(--lp-primary)] inline-flex items-center justify-center">
            <Monitor size={24} />
          </span>
          <div>
            <h1 className="lp-section-title mb-2">尚未发现可连接设备</h1>
            <p className="lp-caption max-w-md m-0">
              瞬连会自动发现同一局域网下的在线设备，你也可以通过 6 位信任码配对，或登录账号跨网同步设备。
            </p>
          </div>
          <div className="flex flex-wrap gap-3 justify-center pt-2">
            <Button
              variant="primary"
              size="md"
              onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
            >
              <QrCode size={15} />
              添加设备
            </Button>
            <Button
              variant="pearl"
              size="md"
              disabled={refreshing}
              onClick={() => void handleRefresh()}
            >
              <RefreshCw size={14} className={refreshing ? "animate-spin" : ""} />
              {refreshing ? "扫描中…" : "刷新发现"}
            </Button>
            <Button
              variant="secondary"
              size="md"
              onClick={() => nav.navigate({ kind: "login" })}
            >
              登录账号
            </Button>
          </div>
        </UtilityCard>
      </div>
    );
  }

  const existingRemark = ui.remarksState[d.id] ?? "";
  const isFavorited = ui.favoritesState.some((f) => f.device_id === d.id);
  const isSessionActive = store.activeSession?.target_device_id === d.id;
  const isRemoteDenied = !d.isLocal && rawDevice?.allow_remote === false;
  const isTrustedRemoteHost =
    !d.isLocal &&
    Boolean(
      rawDevice?.is_trusted || ui.trustedHostsState.some((host) => host.device_id === d.id)
    );
  const localSelfDevice = nav.devices.find((item) => item.isLocal);
  const localControllerName =
    localSelfDevice?.name || store.localHost.device_name || "本机";
  const localControllerOs: MockOs = localSelfDevice?.os ?? "windows";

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
      // Toast surfaced inside context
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
      // Toast surfaced inside context
    } finally {
      setSavingRemark(false);
    }
  };

  const handleDeleteDevice = async () => {
    if (!isTrustedRemoteHost) return;
    try {
      await ui.removeTrustedHostRecord(d.id);
      nav.navigate({ kind: "all-devices" });
    } catch {
      // Toast surfaced inside context
    }
  };

  const handleStopSession = async () => {
    if (stoppingSession) return;
    setStoppingSession(true);
    try {
      await desktopStore.stopSession();
    } catch {
      // Store surfaces error cleanly
    } finally {
      setStoppingSession(false);
    }
  };

  const handleDisconnectHost = async (uuid: string | null) => {
    if (disconnectingHost) return;
    setDisconnectingHost(true);
    try {
      await ui.disconnectActiveHostSession(uuid);
    } catch {
      // Toast surfaced inside context
    } finally {
      setDisconnectingHost(false);
    }
  };

  const handleWake = async () => {
    if (waking) return;
    setWaking(true);
    try {
      await ui.wakeDevice(d.id);
    } catch {
      // Toast surfaced inside context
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
      // Toast surfaced inside context
    }
  };

  const tool = (kind: "file-transfer" | "port-forwarding" | "terminal") =>
    nav.navigate({ kind, deviceId: d.id });

  const wolMatchesDevice = store.lastWolEvent?.target_device_id === d.id;

  const dockDisabledReason = !d.online
    ? "设备当前离线"
    : d.isLocal
      ? "当前为本机设备"
      : isRemoteDenied
        ? "该设备暂不允许远程连接"
        : null;

  const fileTransferEnabled = !dockDisabledReason && gates.fileTransfer.enabled;
  const viewOnlyEnabled = !dockDisabledReason && gates.viewOnly.enabled;
  const terminalEnabled = !dockDisabledReason && gates.terminal.enabled;
  const portMappingEnabled = !dockDisabledReason && gates.portMapping.enabled;

  const stageScreenContent = (
    <div className="flex flex-col items-center justify-center gap-2.5 px-4 text-center">
      <OsTile os={d.os} online={d.online} size="lg" accent={d.online} />
      <div
        className={`text-[15px] font-semibold tracking-[-0.224px] ${
          d.online ? "text-white" : "text-[var(--lp-ink-48)]"
        }`}
      >
        {d.online
          ? isSessionActive
            ? "已建立远程连接"
            : isRemoteDenied
              ? "已禁止被远程控制"
              : d.resolution || d.systemVersion
          : "设备已离线"}
      </div>
      <div
        className={`lp-mono text-[12px] ${
          d.online ? "text-[var(--lp-body-muted)]" : "text-[var(--lp-ink-48)]"
        }`}
      >
        {d.online
          ? isSessionActive
            ? `连接时长 ${formatElapsedDuration(ui.outboundSessionSinceMs, nowMs)}`
            : d.systemVersion || d.ip
          : `${d.lastSeen}${rawDevice?.mac_address ? ` · ${rawDevice.mac_address}` : ""}`}
      </div>
    </div>
  );

  const stageActions = d.online ? (
    d.isLocal ? (
      <Button
        variant="primary"
        size="md"
        onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
      >
        <QrCode size={15} />
        <span>本机配对码</span>
      </Button>
    ) : isSessionActive ? (
      <>
        <Button
          variant="primary"
          size="md"
          onClick={() =>
            void ui.connectToDevice(d.id, {
              viewOnly: Boolean(store.activeSession?.view_only),
            })
          }
        >
          显示远控窗口
        </Button>
        <Button
          variant="pearl"
          size="md"
          pill
          disabled={stoppingSession}
          onClick={() => void handleStopSession()}
        >
          {stoppingSession ? "断开中…" : "断开远控"}
        </Button>
      </>
    ) : !isRemoteDenied ? (
      <Button
        variant="primary"
        size="md"
        disabled={!gates.remoteDesktop.enabled}
        title={gates.remoteDesktop.reason ?? "进入远端桌面"}
        onClick={() => void ui.connectToDevice(d.id, { viewOnly: false })}
      >
        <span>进入桌面</span>
        <ArrowRight size={15} />
      </Button>
    ) : null
  ) : (
    <Button
      variant="primary"
      size="md"
      disabled={waking}
      loading={waking}
      loadingText="发送唤醒中…"
      onClick={() => void handleWake()}
    >
      <Power size={15} />
      <span>局域网唤醒开机</span>
    </Button>
  );

  return (
    <div className="lp-page">
      {/* 1. Stitch 01/02/03/04 Apple Device Header */}
      <div className="flex items-center justify-between gap-4 mb-6">
        <div className="flex items-center gap-3 min-w-0">
          <StatusPill online={d.online} />
          <h1
            className={`lp-page-title truncate ${
              d.online ? "text-[var(--lp-ink)]" : "text-[var(--lp-ink-48)]"
            }`}
            title={d.name}
          >
            {d.name}
          </h1>
        </div>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="circle" aria-label="设备操作" title="设备操作">
              <MoreVertical size={16} />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-44">
            <DropdownMenuLabel>设备操作</DropdownMenuLabel>
            <DropdownMenuItem onSelect={() => void handleRefresh()}>
              <RefreshCw size={14} />
              <span>刷新</span>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={openRemarkEdit}>
              <Pencil size={14} />
              <span>重命名</span>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => setSheet("info")}>
              <Info size={14} />
              <span>设备信息</span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              destructive
              disabled={!isTrustedRemoteHost}
              onSelect={() => {
                if (isTrustedRemoteHost) void handleDeleteDevice();
              }}
            >
              <Trash2 size={14} />
              <span>删除设备</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {/* 2A. Stitch 01: Controlled Expanded Card (Outbound Active Session) */}
      {isSessionActive && (
        <UtilityCard className="mb-6" data-testid="device-controlled-banner">
          <div className="lp-ctrl-top">
            <div className="flex items-center gap-2.5 text-[14px] min-w-0">
              <Radio size={15} className="text-[var(--lp-primary-on-dark)] shrink-0" />
              <strong className="font-semibold text-white shrink-0">被控中</strong>
              <span className="text-[var(--lp-body-muted)] truncate">本机正在控制此电脑</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <Button
                variant="pearl"
                size="xs"
                disabled={stoppingSession}
                onClick={() => void handleStopSession()}
              >
                {stoppingSession ? "断开中…" : "断开所有远控"}
              </Button>
              <button
                type="button"
                aria-label={ctrlExpanded ? "收起远控详情" : "展开远控详情"}
                onClick={() => setCtrlExpanded((prev) => !prev)}
                className="w-7 h-7 rounded-full border-0 bg-white/10 hover:bg-white/20 text-white inline-flex items-center justify-center"
              >
                {ctrlExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>
            </div>
          </div>
          {ctrlExpanded && (
            <div className="lp-ctrl-body">
              <div className="lp-fine mb-3">本账号设备</div>
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <OsTile os={localControllerOs} online size="md" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-semibold text-[var(--lp-ink)] truncate">
                        {localControllerName}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-[var(--lp-parchment)] text-[var(--lp-primary)] text-[11px] font-semibold shrink-0">
                        本机
                      </span>
                    </div>
                    <div className="flex items-center gap-2 mt-1 text-[12px] text-[var(--lp-ink-48)]">
                      <span className="px-2 py-0.5 rounded-full border border-[var(--lp-hairline)] text-[11px] text-[var(--lp-ink-80)]">
                        {store.activeSession?.view_only ? "观看模式" : "远程控制"}
                      </span>
                      <span className="lp-mono">
                        连接时长 {formatElapsedDuration(ui.outboundSessionSinceMs, nowMs)}
                      </span>
                    </div>
                  </div>
                </div>
                <Button
                  variant="pearl"
                  size="xs"
                  disabled={stoppingSession}
                  onClick={() => void handleStopSession()}
                >
                  断开远控
                </Button>
              </div>
            </div>
          )}
        </UtilityCard>
      )}

      {/* 2A-2. Stitch 01: Local Device Controlled Card */}
      {!isSessionActive && isLocalControlled && (
        <UtilityCard className="mb-6" data-testid="local-host-controlled-banner">
          <div className="lp-ctrl-top">
            <div className="flex items-center gap-2.5 text-[14px] min-w-0">
              <Radio size={15} className="text-[var(--lp-primary-on-dark)] shrink-0" />
              <strong className="font-semibold text-white shrink-0">被控中</strong>
              <span className="text-[var(--lp-body-muted)] truncate">
                当前有 {effectiveActiveHostSessions} 台设备正在控制此电脑
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <Button
                variant="pearl"
                size="xs"
                disabled={disconnectingHost}
                onClick={() => void handleDisconnectHost(null)}
              >
                {disconnectingHost ? "断开中…" : "断开所有远控"}
              </Button>
              <button
                type="button"
                aria-label={ctrlExpanded ? "收起远控详情" : "展开远控详情"}
                onClick={() => setCtrlExpanded((prev) => !prev)}
                className="w-7 h-7 rounded-full border-0 bg-white/10 hover:bg-white/20 text-white inline-flex items-center justify-center"
              >
                {ctrlExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>
            </div>
          </div>
          {ctrlExpanded && (
            <div className="lp-ctrl-body">
              <div className="lp-fine mb-3">当前控制端</div>
              <div className="flex flex-col gap-3">
                {connectedControllers.length > 0 ? (
                  connectedControllers.map((client) => (
                    <div key={client.uuid} className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <OsTile os={client.os} online size="md" />
                        <div className="min-w-0">
                          <div className="text-[14px] font-semibold text-[var(--lp-ink)] truncate">
                            {client.name}
                          </div>
                          <div className="flex items-center gap-2 mt-1 text-[12px] text-[var(--lp-ink-48)]">
                            <span className="px-2 py-0.5 rounded-full border border-[var(--lp-hairline)] text-[11px] text-[var(--lp-ink-80)]">
                              {client.viewOnly ? "观看模式" : "远程控制"}
                            </span>
                            <span className="lp-mono">
                              连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                            </span>
                          </div>
                        </div>
                      </div>
                      <Button
                        variant="pearl"
                        size="xs"
                        disabled={disconnectingHost}
                        onClick={() => void handleDisconnectHost(client.uuid)}
                      >
                        断开远控
                      </Button>
                    </div>
                  ))
                ) : (
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <OsTile os="windows" online size="md" />
                      <div className="min-w-0">
                        <div className="text-[14px] font-semibold text-[var(--lp-ink)]">
                          远程控制端
                        </div>
                        <div className="flex items-center gap-2 mt-1 text-[12px] text-[var(--lp-ink-48)]">
                          <span className="px-2 py-0.5 rounded-full border border-[var(--lp-hairline)] text-[11px] text-[var(--lp-ink-80)]">
                            {hostStatus?.view_only_enforced ? "观看模式" : "远程控制"}
                          </span>
                          <span className="lp-mono">
                            连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                          </span>
                        </div>
                      </div>
                    </div>
                    <Button
                      variant="pearl"
                      size="xs"
                      disabled={disconnectingHost}
                      onClick={() => void handleDisconnectHost(null)}
                    >
                      断开远控
                    </Button>
                  </div>
                )}
              </div>
            </div>
          )}
        </UtilityCard>
      )}

      {/* 2A-3. Remote Device Controlled By Another Device */}
      {!isSessionActive && !isLocalControlled && rawDevice?.status === "in_session" && (
        <UtilityCard className="mb-6">
          <div className="lp-ctrl-top">
            <div className="flex items-center gap-2.5 text-[14px]">
              <Radio size={15} className="text-[var(--lp-primary-on-dark)] shrink-0" />
              <strong className="font-semibold text-white shrink-0">被控中</strong>
              <span className="text-[var(--lp-body-muted)]">此设备正在被其他设备控制</span>
            </div>
          </div>
        </UtilityCard>
      )}

      {/* 2B. Stitch 04: Remote Device Disallows Remote Control */}
      {isRemoteDenied && (
        <UtilityCard
          role="status"
          className="mb-6 px-6 py-5 flex items-start gap-3.5"
        >
          <span className="w-6 h-6 rounded-full bg-[var(--lp-primary)] text-white text-[13px] font-semibold inline-flex items-center justify-center shrink-0 mt-0.5">
            i
          </span>
          <div>
            <div className="lp-card-title">暂不允许远程连接</div>
            <p className="lp-caption mt-1 mb-0">
              暂不允许远程连接，请在被控端【设置】-【安全】中开启
            </p>
          </div>
        </UtilityCard>
      )}

      {/* 3. Stitch 01/02/03/04: Hardware Display Stage + Directly Attached 5-Cell Action Strip */}
      <UtilityCard>
        <HardwareDisplayStage
          online={d.online}
          screenContent={stageScreenContent}
          actions={stageActions}
          footerNote={
            !d.online && wolMatchesDevice && store.lastWolEvent ? (
              <small className="text-[var(--lp-primary)] text-[12px] font-semibold">
                已向 {store.lastWolEvent.mac_address} 发送唤醒魔术包
              </small>
            ) : undefined
          }
        />

        {/* Directly Attached 5-Cell Action Strip (ZERO commercial badges) */}
        <div className="lp-strip">
          <DockActionCell
            enabled={fileTransferEnabled}
            reason={dockDisabledReason ?? gates.fileTransfer.reason}
            onClick={() => tool("file-transfer")}
          >
            <FolderSync size={15} />
            <span>文件传输</span>
          </DockActionCell>
          <DockActionCell
            enabled={viewOnlyEnabled}
            reason={dockDisabledReason ?? gates.viewOnly.reason}
            onClick={() => void ui.connectToDevice(d.id, { viewOnly: true })}
          >
            <Eye size={15} />
            <span>观看模式</span>
          </DockActionCell>
          <DockActionCell
            enabled={terminalEnabled}
            reason={dockDisabledReason ?? gates.terminal.reason}
            onClick={() => tool("terminal")}
          >
            <Terminal size={15} />
            <span>终端</span>
          </DockActionCell>
          <DockActionCell
            enabled={portMappingEnabled}
            reason={dockDisabledReason ?? gates.portMapping.reason}
            onClick={() => tool("port-forwarding")}
          >
            <Network size={15} />
            <span>端口映射</span>
          </DockActionCell>
          <button
            type="button"
            aria-label="更多操作"
            title="更多工具"
            onClick={() => setSheet("tools")}
            className="lp-strip-item"
          >
            <LayoutGrid size={16} />
          </button>
        </div>
      </UtilityCard>

      {/* Stitch 05: More Tools Modal + Remark Edit + Device Info Sheets */}
      <Sheet
        title={sheet === "edit" ? "编辑备注" : sheet === "tools" ? "更多工具" : "设备信息"}
        size={sheet === "tools" ? "md" : "sm"}
        open={!!sheet}
        close={() => setSheet(null)}
      >
        {sheet === "edit" ? (
          <form className="form" onSubmit={(e) => void handleSaveRemark(e)}>
            <label className="flex flex-col gap-2 text-[13px] font-semibold text-[var(--lp-ink)]">
              备注名称
              <Input
                value={remarkDraft}
                maxLength={32}
                onChange={(e) => setRemarkDraft(e.target.value)}
                autoFocus
                placeholder={rawDevice?.name || d.name}
              />
            </label>
            <div className="flex gap-2.5 pt-2">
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
                  variant="pearl"
                  type="button"
                  disabled={savingRemark}
                  onClick={() => void handleClearRemark()}
                >
                  清除备注
                </Button>
              )}
            </div>
          </form>
        ) : sheet === "tools" ? (
          <div className="flex flex-col gap-2.5">
            <button
              type="button"
              disabled={!fileTransferEnabled}
              onClick={() => {
                setSheet(null);
                tool("file-transfer");
              }}
              className="lp-modal-row w-full text-left disabled:opacity-45"
            >
              <span className="inline-flex items-center gap-3">
                <FolderSync size={16} />
                <span>文件传输</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              disabled={!viewOnlyEnabled}
              onClick={() => {
                setSheet(null);
                void ui.connectToDevice(d.id, { viewOnly: true });
              }}
              className="lp-modal-row w-full text-left disabled:opacity-45"
            >
              <span className="inline-flex items-center gap-3">
                <Eye size={16} />
                <span>观看模式</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              disabled={!terminalEnabled}
              onClick={() => {
                setSheet(null);
                tool("terminal");
              }}
              className="lp-modal-row w-full text-left disabled:opacity-45"
            >
              <span className="inline-flex items-center gap-3">
                <Terminal size={16} />
                <span>终端</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              disabled={!portMappingEnabled}
              onClick={() => {
                setSheet(null);
                tool("port-forwarding");
              }}
              className="lp-modal-row w-full text-left disabled:opacity-45"
            >
              <span className="inline-flex items-center gap-3">
                <Network size={16} />
                <span>端口映射</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <div className="h-px bg-[var(--lp-divider-soft)] my-1" />
            <button
              type="button"
              onClick={() => {
                setSheet(null);
                void handleToggleFavorite();
              }}
              className="lp-modal-row w-full text-left"
            >
              <span className="inline-flex items-center gap-3">
                {isFavorited ? <StarOff size={16} /> : <Star size={16} />}
                <span>{isFavorited ? "取消收藏" : "收藏设备"}</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              onClick={() => {
                setSheet(null);
                ui.openLanPairModal("redeem", d.ip !== "—" ? d.ip : undefined);
              }}
              className="lp-modal-row w-full text-left"
            >
              <span className="inline-flex items-center gap-3">
                <QrCode size={16} />
                <span>信任码固定配对</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              onClick={() => setSheet("info")}
              className="lp-modal-row w-full text-left"
            >
              <span className="inline-flex items-center gap-3">
                <Info size={16} />
                <span>设备信息</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
            <button
              type="button"
              onClick={() => {
                setSheet(null);
                nav.navigate({ kind: "settings" });
              }}
              className="lp-modal-row w-full text-left"
            >
              <span className="inline-flex items-center gap-3">
                <Settings size={16} />
                <span>偏好设置</span>
              </span>
              <ChevronRight size={15} className="text-[var(--lp-ink-48)]" />
            </button>
          </div>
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
  const [bannerDismissed, setBannerDismissed] = useState(false);

  const hostStatus = ui.hostStatusState ?? store.hostRuntimeStatus;
  const controllerOnly = isHostControllerOnly(hostStatus);
  const activeHostSessions = Math.max(
    hostStatus?.active_sessions ?? store.localHost.active_sessions ?? 0,
    ui.hostControlledPeers?.length ?? 0,
    ui.trustedClientsState.filter((c) => c.connected).length
  );
  const computers = nav.devices.filter((d) => d.category === "computer");
  const mobiles = nav.devices.filter((d) => d.category === "mobile");

  const groups = [
    ["computer", "电脑", computers] as const,
    ...(mobiles.length > 0 ? ([["mobile", "手机/平板", mobiles] as const] as const) : []),
  ];

  return (
    <div className="lp-page">
      <h1 className="lp-page-title mb-6">全部设备</h1>

      {/* Stitch 06: Dismissible Apple Guide Card */}
      {!bannerDismissed && (
        <UtilityCard className="px-6 py-5 mb-7 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <span className="w-6 h-6 rounded-full bg-[var(--lp-primary)] text-white text-[12px] font-semibold inline-flex items-center justify-center mt-0.5 shrink-0">
              i
            </span>
            <div className="min-w-0">
              <div className="lp-card-title">添加你的其他设备</div>
              <p className="lp-caption mt-1 mb-0">
                在其他设备登录瞬连或通过局域网配对码绑定后，即可进行远程控制与文件传输。
              </p>
              <div className="mt-3.5">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
                >
                  如何添加设备
                </Button>
              </div>
            </div>
          </div>
          <Button
            variant="ghost"
            size="icon"
            aria-label="关闭提示"
            onClick={() => setBannerDismissed(true)}
            className="shrink-0"
          >
            <X size={15} />
          </Button>
        </UtilityCard>
      )}

      {nav.devices.length === 0 ? (
        <UtilityCard className="p-10 flex flex-col items-center text-center gap-3.5">
          <span className="w-11 h-11 rounded-full bg-[var(--lp-parchment)] text-[var(--lp-primary)] inline-flex items-center justify-center">
            <Monitor size={22} />
          </span>
          <b className="text-[16px] font-semibold text-[var(--lp-ink)]">
            {store.loading ? "正在扫描局域网设备…" : "暂未发现设备"}
          </b>
          <p className="lp-caption max-w-md m-0">
            请确保目标设备已启动瞬连，或通过局域网配对码绑定设备。
          </p>
          <Button variant="primary" size="sm" onClick={() => ui.openLanPairModal("redeem")}>
            如何添加设备
          </Button>
        </UtilityCard>
      ) : (
        <div className="space-y-6">
          {groups.map(([type, label, list]) => (
            <details open key={type}>
              <summary className="flex items-center gap-1.5 text-[13px] font-semibold text-[var(--lp-ink-48)] mb-3 list-none cursor-pointer select-none">
                <ChevronDown size={14} />
                <span>
                  {label} {list.length}
                </span>
              </summary>
              <UtilityCard>
                {list.map((d, idx) => (
                  <div
                    key={d.id}
                    className={`h-[68px] px-6 flex items-center justify-between gap-3 hover:bg-[var(--lp-pearl)] transition-colors ${
                      idx > 0 ? "border-t border-[var(--lp-divider-soft)]" : ""
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() =>
                        type === "computer"
                          ? nav.navigate({ kind: "device", deviceId: d.id })
                          : setInfo(d)
                      }
                      className="flex items-center gap-3.5 min-w-0 flex-1 text-left border-0 bg-transparent p-0"
                    >
                      <OsTile os={d.os} tablet={d.name.includes("iPad")} online={d.online} />
                      <span
                        className={`text-[15px] font-semibold truncate ${
                          d.online ? "text-[var(--lp-ink)]" : "text-[var(--lp-ink-48)]"
                        }`}
                      >
                        {d.name}
                      </span>
                      {d.isLocal && (
                        <span className="px-2.5 py-0.5 rounded-full bg-[var(--lp-parchment)] text-[var(--lp-primary)] text-[11px] font-semibold shrink-0">
                          本机
                        </span>
                      )}
                      {(() => {
                        const raw = ui.getRawDevice(d.id);
                        const ctrlCount =
                          (store.activeSession?.target_device_id === d.id ? 1 : 0) +
                          (d.isLocal ? activeHostSessions : 0) +
                          (!d.isLocal &&
                          store.activeSession?.target_device_id !== d.id &&
                          raw?.status === "in_session"
                            ? 1
                            : 0);
                        return ctrlCount > 0 ? (
                          <span className="lp-ctrl-pill !ml-0" title="被控中">
                            <Radio size={10} />
                            {ctrlCount}
                          </span>
                        ) : null;
                      })()}
                    </button>
                    <div className="flex items-center gap-2 shrink-0">
                      <Button
                        variant="ghost"
                        size="icon"
                        title={`${d.name} 设备信息`}
                        aria-label={`${d.name} 设备信息`}
                        onClick={() => setInfo(d)}
                      >
                        <Info size={16} />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`进入 ${d.name}`}
                        onClick={() =>
                          type === "computer"
                            ? nav.navigate({ kind: "device", deviceId: d.id })
                            : setInfo(d)
                        }
                      >
                        <ChevronRight size={16} />
                      </Button>
                    </div>
                  </div>
                ))}
              </UtilityCard>
            </details>
          ))}
        </div>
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
  const [editingFav, setEditingFav] = useState<PartnerFavorite | null>(null);
  const [editNoteDraft, setEditNoteDraft] = useState("");
  const [savingNote, setSavingNote] = useState(false);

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
      // Toast surfaced inside context
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveEditRemark = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingFav || savingNote) return;
    const trimmed = editNoteDraft.trim();
    setSavingNote(true);
    try {
      await ui.addPartnerFavorite({
        device_id: editingFav.device_id,
        nine_digit_code: editingFav.nine_digit_code ?? null,
        name: editingFav.name,
        remark: trimmed || null,
        os: editingFav.os,
        spki_sha256: editingFav.spki_sha256 ?? null,
      });
      setEditingFav(null);
    } catch {
      // Toast surfaced inside context
    } finally {
      setSavingNote(false);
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
    <div className="lp-page">
      {/* Stitch 08: Favorites Header */}
      <div className="flex items-center justify-between gap-3 mb-7">
        <h1 className="lp-page-title">收藏设备</h1>
        <Button
          variant="secondary"
          size="sm"
          disabled={favUnavailable}
          title={favUnavailable ? "收藏设备服务当前未启用" : undefined}
          onClick={() => {
            setCode("");
            setNote("");
            setOs("windows");
            setOpen(true);
          }}
        >
          <Plus size={14} />
          添加收藏设备
        </Button>
      </div>

      {favUnavailable && (
        <UtilityCard role="status" className="mb-5 px-5 py-3.5 lp-caption">
          收藏设备服务尚未在当前客户端启用，连接控制服务器后可自动同步收藏列表。
        </UtilityCard>
      )}

      {ui.favoritesState.length === 0 ? (
        <UtilityCard className="py-14 px-6 text-center lp-caption">
          暂无收藏设备，点击右上角「添加收藏设备」或从设备详情菜单收藏
        </UtilityCard>
      ) : (
        <UtilityCard>
          {ui.favoritesState.map((f, idx) => {
            const live = ui.getRawDevice(f.device_id);
            const isOnline = live
              ? live.status === "online" || live.status === "in_session"
              : false;
            const displayCode = f.nine_digit_code ? formatId(f.nine_digit_code) : f.device_id;
            const displayName = f.remark?.trim() || f.name;
            return (
              <div
                key={f.device_id}
                className={`h-[80px] px-6 flex items-center justify-between gap-3 ${
                  idx > 0 ? "border-t border-[var(--lp-divider-soft)]" : ""
                }`}
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <OsTile os={f.os} online={isOnline || Boolean(f.nine_digit_code)} size="md" />
                  <div className="min-w-0">
                    <div className="text-[15px] font-semibold text-[var(--lp-ink)] truncate">
                      {displayName}
                    </div>
                    <div className="lp-mono text-[12.5px] text-[var(--lp-ink-48)] mt-0.5">
                      {displayCode}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => {
                      if (live && isOnline) {
                        nav.navigate({ kind: "device", deviceId: live.device_id });
                      } else {
                        nav.assist(displayCode);
                      }
                    }}
                  >
                    连接
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="circle" aria-label="更多操作">
                        <MoreHorizontal size={16} />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        onSelect={() => {
                          setEditingFav(f);
                          setEditNoteDraft(f.remark?.trim() || f.name);
                        }}
                      >
                        <Pencil size={14} />
                        <span>编辑备注</span>
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        destructive
                        disabled={removingId === f.device_id}
                        onSelect={() => void handleRemove(f)}
                      >
                        <StarOff size={14} />
                        <span>取消收藏</span>
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </div>
            );
          })}
        </UtilityCard>
      )}

      <Sheet title="添加收藏设备" open={open} close={() => setOpen(false)}>
        <form className="form" onSubmit={(e) => void handleAdd(e)}>
          <label className="flex flex-col gap-1.5 text-[13px] font-semibold text-[var(--lp-ink)]">
            9 位协助设备 ID
            <Input
              autoFocus
              value={code}
              inputMode="numeric"
              onChange={(e) => setCode(formatId(e.target.value))}
              placeholder="例如 641 730 578"
            />
          </label>
          {validationError && <p className="error m-0">{validationError}</p>}
          <label className="flex flex-col gap-1.5 text-[13px] font-semibold text-[var(--lp-ink)]">
            备注名称
            <Input
              value={note}
              maxLength={32}
              onChange={(e) => setNote(e.target.value)}
              placeholder="伙伴设备名称（选填）"
            />
          </label>
          <div className="between">
            <span className="text-[13px] font-semibold text-[var(--lp-ink)]">操作系统</span>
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

      <Sheet
        title="编辑备注"
        open={Boolean(editingFav)}
        close={() => setEditingFav(null)}
      >
        <form className="form" onSubmit={(e) => void handleSaveEditRemark(e)}>
          <label className="flex flex-col gap-1.5 text-[13px] font-semibold text-[var(--lp-ink)]">
            备注名称
            <Input
              autoFocus
              maxLength={32}
              value={editNoteDraft}
              onChange={(e) => setEditNoteDraft(e.target.value)}
              placeholder={editingFav?.name ?? "输入备注"}
            />
          </label>
          <Button
            type="submit"
            variant="primary"
            disabled={savingNote}
            loading={savingNote}
            loadingText="保存中…"
          >
            保存备注
          </Button>
        </form>
      </Sheet>
    </div>
  );
}
