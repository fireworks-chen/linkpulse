import { useEffect, useMemo, useState } from "react";
import { Button, Input } from "@pikoloo/darwin-ui";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "../UuPopup";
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
import { DesktopScene } from "../DesktopScene";
import { formatElapsedDuration } from "../HostControlledBar";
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
      className={`w-full h-full flex items-center justify-center gap-2 text-[13px] transition-colors ${
        enabled
          ? "text-[#1f2329] hover:bg-[#f7f9fc] cursor-pointer"
          : "text-[#b8bec8] cursor-default !opacity-100"
      }`}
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
      <div className="uu-page max-w-[720px]">
        <div className="uu-card p-10 flex flex-col items-center text-center gap-4">
          <Monitor size={34} className="text-[#266eff]" />
          <div>
            <h1 className="uu-page-title text-[18px] font-semibold mb-1.5">
              尚未发现可连接设备
            </h1>
            <p className="text-[13px] text-[#8f959e] max-w-md leading-relaxed">
              瞬连会自动发现同一局域网下的在线设备，你也可以通过 6 位信任码配对，或登录账号跨网同步设备。
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5 justify-center pt-1">
            <button
              type="button"
              className="uu-btn uu-btn-primary inline-flex items-center gap-1.5 h-8 px-4 rounded-[6px] text-[13px] font-medium bg-[#266eff] text-white hover:bg-[#1a5be6]"
              onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
            >
              <QrCode size={14} />
              添加设备
            </button>
            <button
              type="button"
              disabled={refreshing}
              className="uu-btn inline-flex items-center gap-1.5 h-8 px-4 rounded-[6px] text-[13px] border border-[#d8dde6] bg-white text-[#1f2329] hover:bg-[#f6f8fb]"
              onClick={() => void handleRefresh()}
            >
              <RefreshCw size={14} />
              {refreshing ? "扫描中…" : "刷新发现"}
            </button>
            <button
              type="button"
              className="uu-btn inline-flex items-center gap-1.5 h-8 px-4 rounded-[6px] text-[13px] border border-[#d8dde6] bg-white text-[#1f2329] hover:bg-[#f6f8fb]"
              onClick={() => nav.navigate({ kind: "login" })}
            >
              登录账号
            </button>
          </div>
        </div>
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

  const handleDeleteDevice = async () => {
    if (!isTrustedRemoteHost) return;
    try {
      await ui.removeTrustedHostRecord(d.id);
      nav.navigate({ kind: "all-devices" });
    } catch {
      // Toast surfaced inside context action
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
      // Toast surfaced inside context action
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

  return (
    <div className="uu-page max-w-[720px]">
      {/* 1. Single-Line Header (1:1 UU Remote) */}
      <div className="uu-device-head flex items-center gap-2.5 mb-5 min-w-0">
        {d.online ? (
          <span className="uu-pill-online inline-flex items-center gap-1.5 px-2.5 h-[22px] rounded-full bg-[#1f2329] text-white text-[12px] font-medium shrink-0">
            <span className="w-1.5 h-1.5 rounded-full bg-[#18c964]" />
            在线
          </span>
        ) : (
          <span className="uu-pill-offline inline-flex items-center px-2.5 h-[22px] rounded-full bg-[#eef0f4] text-[#8f959e] text-[12px] font-medium shrink-0">
            离线
          </span>
        )}
        <h1
          className={`uu-page-title text-[22px] font-bold tracking-tight truncate ${
            d.online ? "text-[#1f2329]" : "text-[#555c68]"
          }`}
          title={d.name}
        >
          {d.name}
        </h1>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              aria-label="设备操作"
              title="设备操作"
              className="uu-btn-ghost w-7 h-7 rounded-[6px] hover:bg-[#ebeef4] inline-flex items-center justify-center text-[#555c68] shrink-0"
            >
              <MoreVertical size={16} />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            <DropdownMenuItem onSelect={() => void handleRefresh()}>
              <RefreshCw size={14} />
              刷新
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={openRemarkEdit}>
              <Pencil size={14} />
              重命名
            </DropdownMenuItem>
            <DropdownMenuItem
              disabled={!isTrustedRemoteHost}
              onSelect={() => {
                if (isTrustedRemoteHost) void handleDeleteDevice();
              }}
            >
              <Trash2 size={14} />
              删除设备
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {/* 2A. Conditional Status Banner: Outbound Active Session Targeting This Device */}
      {isSessionActive && (
        <div
          className={`uu-ctrl-banner mb-4 rounded-[8px] overflow-hidden border ${
            ctrlExpanded ? "border-[#8cb5ff]" : "border-[#d6e6ff]"
          }`}
          data-testid="device-controlled-banner"
        >
          <div className="px-4 py-2.5 flex items-center justify-between gap-3 bg-[#e8f2ff]">
            <div className="flex items-center gap-2.5 text-[13.5px] min-w-0">
              <Radio size={15} className="text-[#266eff] shrink-0" />
              <strong className="text-[#266eff] font-semibold shrink-0">被控中</strong>
              <span className="w-px h-3.5 bg-[#bdd4fa] shrink-0" />
              <span className="text-[#266eff] truncate">本机正在控制此电脑</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={stoppingSession}
                onClick={() => void handleStopSession()}
                className="uu-btn h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
              >
                {stoppingSession ? "断开中…" : "断开所有远控"}
              </button>
              <button
                type="button"
                aria-label={ctrlExpanded ? "收起远控详情" : "展开远控详情"}
                onClick={() => setCtrlExpanded((prev) => !prev)}
                className="w-6 h-6 rounded hover:bg-[#d8e8ff] inline-flex items-center justify-center text-[#266eff]"
              >
                {ctrlExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>
            </div>
          </div>
          {ctrlExpanded && (
            <div className="uu-ctrl-banner-body bg-white px-4 py-3 border-t border-[#d6e6ff]">
              <div className="text-[12px] text-[#8f959e] mb-2.5">本账号设备</div>
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <OsTile os={localControllerOs} online size="md" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-medium text-[#1f2329] truncate">
                        {localControllerName}
                      </span>
                      <span className="uu-tag-local px-1.5 py-0.5 rounded bg-[#e8f2ff] text-[#266eff] text-[11px] font-medium shrink-0">
                        本机
                      </span>
                    </div>
                    <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[#8f959e]">
                      <span className="px-1.5 py-0.5 border border-[#e5e7ec] rounded text-[11px] text-[#555c68]">
                        {store.activeSession?.view_only ? "观看模式" : "远程控制"}
                      </span>
                      <span className="mono">
                        连接时长 {formatElapsedDuration(ui.outboundSessionSinceMs, nowMs)}
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={stoppingSession}
                  onClick={() => void handleStopSession()}
                  className="uu-btn h-7 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                >
                  断开远控
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 2A-2. Conditional Status Banner: Local Device Is Currently Being Controlled */}
      {!isSessionActive && isLocalControlled && (
        <div
          className={`uu-ctrl-banner mb-4 rounded-[8px] overflow-hidden border ${
            ctrlExpanded ? "border-[#8cb5ff]" : "border-[#d6e6ff]"
          }`}
          data-testid="local-host-controlled-banner"
        >
          <div className="px-4 py-2.5 flex items-center justify-between gap-3 bg-[#e8f2ff]">
            <div className="flex items-center gap-2.5 text-[13.5px] min-w-0">
              <Radio size={15} className="text-[#266eff] shrink-0" />
              <strong className="text-[#266eff] font-semibold shrink-0">被控中</strong>
              <span className="w-px h-3.5 bg-[#bdd4fa] shrink-0" />
              <span className="text-[#266eff] truncate">
                当前有 {effectiveActiveHostSessions} 台设备正在控制此电脑
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={disconnectingHost}
                onClick={() => void handleDisconnectHost(null)}
                className="uu-btn h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
              >
                {disconnectingHost ? "断开中…" : "断开所有远控"}
              </button>
              <button
                type="button"
                aria-label={ctrlExpanded ? "收起远控详情" : "展开远控详情"}
                onClick={() => setCtrlExpanded((prev) => !prev)}
                className="w-6 h-6 rounded hover:bg-[#d8e8ff] inline-flex items-center justify-center text-[#266eff]"
              >
                {ctrlExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>
            </div>
          </div>
          {ctrlExpanded && (
            <div className="uu-ctrl-banner-body bg-white px-4 py-3 border-t border-[#d6e6ff]">
              <div className="text-[12px] text-[#8f959e] mb-2.5">当前控制端</div>
              <div className="flex flex-col gap-3">
                {connectedControllers.length > 0 ? (
                  connectedControllers.map((client) => (
                    <div
                      key={client.uuid}
                      className="flex items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <OsTile os={client.os} online size="md" />
                        <div className="min-w-0">
                          <div className="text-[14px] font-medium text-[#1f2329] truncate">
                            {client.name}
                          </div>
                          <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[#8f959e]">
                            <span className="px-1.5 py-0.5 border border-[#e5e7ec] rounded text-[11px] text-[#555c68]">
                              {client.viewOnly ? "观看模式" : "远程控制"}
                            </span>
                            <span className="mono">
                              连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                            </span>
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={disconnectingHost}
                        onClick={() => void handleDisconnectHost(client.uuid)}
                        className="uu-btn h-7 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                      >
                        断开远控
                      </button>
                    </div>
                  ))
                ) : (
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <OsTile os="windows" online size="md" />
                      <div className="min-w-0">
                        <div className="text-[14px] font-medium text-[#1f2329]">远程控制端</div>
                        <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[#8f959e]">
                          <span className="px-1.5 py-0.5 border border-[#e5e7ec] rounded text-[11px] text-[#555c68]">
                            {hostStatus?.view_only_enforced ? "观看模式" : "远程控制"}
                          </span>
                          <span className="mono">
                            连接时长 {formatElapsedDuration(ui.hostControlledSinceMs, nowMs)}
                          </span>
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={disconnectingHost}
                      onClick={() => void handleDisconnectHost(null)}
                      className="uu-btn h-7 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                    >
                      断开远控
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 2A-3. Remote Device Controlled By Another Device */}
      {!isSessionActive && !isLocalControlled && rawDevice?.status === "in_session" && (
        <div className="uu-ctrl-banner mb-4 rounded-[8px] overflow-hidden border border-[#d6e6ff]">
          <div className="px-4 py-2.5 flex items-center gap-2.5 text-[13.5px] bg-[#e8f2ff]">
            <Radio size={15} className="text-[#266eff] shrink-0" />
            <strong className="text-[#266eff] font-semibold shrink-0">被控中</strong>
            <span className="w-px h-3.5 bg-[#bdd4fa] shrink-0" />
            <span className="text-[#266eff] truncate">此设备正在被其他设备控制</span>
          </div>
        </div>
      )}

      {/* 2B. Conditional Status Banner: Remote Device Disallows Remote Control */}
      {isRemoteDenied && (
        <div
          role="status"
          className="uu-notice-banner mb-4 px-4 py-3 rounded-[8px] bg-[#f7f8fa] border border-[#eef0f4] flex items-center gap-2.5 text-[13px] text-[#555c68]"
        >
          <span className="w-4 h-4 rounded-full bg-[#266eff] text-white text-[11px] font-bold inline-flex items-center justify-center shrink-0">
            i
          </span>
          <span>暂不允许远程连接，请在被控端【设置】-【安全】中开启</span>
        </div>
      )}

      {/* 3. Hero Preview Card + Directly Attached 5-Cell Action Strip (ZERO elements below!) */}
      <div className="uu-hero-card uu-card overflow-hidden">
        <div
          className={`uu-hero-preview relative overflow-hidden h-[272px] flex flex-col items-center justify-center ${
            d.online ? "" : "asleep"
          }`}
        >
          <DesktopScene os={d.os} />

          {d.online ? (
            d.isLocal ? (
              <div className="relative z-10 flex items-center justify-center">
                <button
                  type="button"
                  className="uu-hero-enter inline-flex items-center gap-2 px-5 h-10 rounded-full bg-black/30 hover:bg-black/45 text-white text-[14.5px] font-medium backdrop-blur-sm transition-colors"
                  onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
                >
                  <QrCode size={16} />
                  <span>本机配对码</span>
                </button>
              </div>
            ) : isSessionActive ? (
              <div className="absolute inset-0 z-10 bg-[#0f172a]/45 backdrop-blur-[2px] flex flex-col items-center justify-center gap-3">
                <Monitor size={40} className="text-white/85" strokeWidth={1.5} />
                <span className="text-white/90 text-[13.5px]">已建立远程连接</span>
                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    className="uu-btn uu-btn-primary h-9 px-5 rounded-[6px] bg-[#266eff] hover:bg-[#1a5be6] text-white text-[13.5px] font-medium shadow-sm"
                    onClick={() =>
                      void ui.connectToDevice(d.id, {
                        viewOnly: Boolean(store.activeSession?.view_only),
                      })
                    }
                  >
                    显示远控窗口
                  </button>
                  <button
                    type="button"
                    disabled={stoppingSession}
                    className="uu-btn h-9 px-4 rounded-[6px] bg-white/15 hover:bg-white/25 border border-white/30 text-white text-[13px]"
                    onClick={() => void handleStopSession()}
                  >
                    断开远控
                  </button>
                </div>
              </div>
            ) : !isRemoteDenied ? (
              <div className="relative z-10 flex items-center justify-center">
                <button
                  type="button"
                  className="uu-hero-enter inline-flex items-center gap-2 px-5 h-10 rounded-full bg-black/30 hover:bg-black/45 text-white text-[15px] font-medium backdrop-blur-sm transition-colors"
                  disabled={!gates.remoteDesktop.enabled}
                  title={gates.remoteDesktop.reason ?? "进入远端桌面"}
                  onClick={() => void ui.connectToDevice(d.id, { viewOnly: false })}
                >
                  <span>进入桌面</span>
                  <ArrowRight size={16} />
                </button>
              </div>
            ) : null
          ) : (
            <div className="absolute inset-0 z-10 bg-[#0f172a]/40 flex flex-col items-center justify-center text-center gap-2.5 px-4">
              <span className="text-white/95 text-[15px] font-semibold">设备已离线</span>
              <span className="text-white/75 text-[12px]">
                {d.lastSeen}
                {rawDevice?.mac_address ? ` · ${rawDevice.mac_address}` : ""}
              </span>
              <button
                type="button"
                disabled={waking}
                onClick={() => void handleWake()}
                className="uu-btn uu-btn-primary mt-1 inline-flex items-center gap-1.5 h-8 px-4 rounded-[6px] bg-[#266eff] hover:bg-[#1a5be6] text-white text-[13px] font-medium shadow-sm"
              >
                <Power size={14} />
                {waking ? "发送唤醒中…" : "局域网唤醒开机"}
              </button>
              {wolMatchesDevice && store.lastWolEvent && (
                <small className="text-[#bbf7d0] text-[11.5px]">
                  已向 {store.lastWolEvent.mac_address} 发送唤醒魔术包
                </small>
              )}
            </div>
          )}
        </div>

        {/* Directly Attached 5-Cell Action Strip (ZERO VIP/限免 badges, ZERO footer banners) */}
        <div className="uu-hero-dock h-[52px] bg-white grid grid-cols-[1fr_1fr_1fr_1fr_58px] divide-x divide-[#eef0f4] border-t border-[#eef0f4]">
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
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label="更多操作"
                title="更多工具"
                className="w-full h-full inline-flex items-center justify-center text-[#1f2329] hover:bg-[#f7f9fc] transition-colors"
              >
                <LayoutGrid size={16} />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={openRemarkEdit}>
                <Pencil size={14} />
                编辑备注
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void handleToggleFavorite()}>
                {isFavorited ? <StarOff size={14} /> : <Star size={14} />}
                {isFavorited ? "取消收藏" : "收藏设备"}
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() =>
                  ui.openLanPairModal("redeem", d.ip !== "—" ? d.ip : undefined)
                }
              >
                <QrCode size={14} />
                信任码固定配对
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => setSheet("info")}>
                <Info size={14} />
                设备信息
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => nav.navigate({ kind: "settings" })}>
                <Settings size={14} />
                偏好设置
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Remark Edit & Device Info Sheets */}
      <Sheet
        title={sheet === "edit" ? "编辑备注" : "设备信息"}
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
    <div className="uu-page max-w-[720px]">
      <h1 className="uu-page-title text-[22px] font-bold mb-5">全部设备</h1>

      {/* Dismissible Info Banner (1:1 UU Remote) */}
      {!bannerDismissed && (
        <div className="uu-card bg-[#f7f8fa] px-5 py-4 mb-5 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <span className="w-5 h-5 rounded-full bg-[#266eff] text-white text-[11px] font-bold inline-flex items-center justify-center mt-0.5 shrink-0">
              i
            </span>
            <div className="min-w-0">
              <div className="text-[14px] font-semibold text-[#1f2329]">添加你的其他设备</div>
              <div className="text-[12.5px] text-[#555c68] mt-1">
                在其他设备登录瞬连或通过局域网配对码绑定后，即可进行远程控制与文件传输。
              </div>
              <button
                type="button"
                className="uu-btn mt-3 h-7 px-3 rounded-[6px] border border-[#d8dde6] bg-white text-[12.5px] text-[#1f2329] hover:bg-[#f6f8fb]"
                onClick={() => ui.openLanPairModal(controllerOnly ? "redeem" : "share")}
              >
                如何添加设备
              </button>
            </div>
          </div>
          <button
            type="button"
            aria-label="关闭提示"
            onClick={() => setBannerDismissed(true)}
            className="text-[#8f959e] hover:text-[#1f2329] p-1 rounded shrink-0"
          >
            <X size={15} />
          </button>
        </div>
      )}

      {nav.devices.length === 0 ? (
        <div className="uu-card p-8 flex flex-col items-center text-center gap-3">
          <Monitor size={30} className="text-[#266eff]" />
          <b className="text-[14px] text-[#1f2329]">
            {store.loading ? "正在扫描局域网设备…" : "暂未发现设备"}
          </b>
          <p className="text-[12.5px] text-[#8f959e] max-w-md">
            请确保目标设备已启动瞬连，或通过局域网配对码绑定设备。
          </p>
          <button
            type="button"
            className="uu-btn uu-btn-primary h-8 px-4 rounded-[6px] bg-[#266eff] text-white text-[13px] hover:bg-[#1a5be6]"
            onClick={() => ui.openLanPairModal("redeem")}
          >
            如何添加设备
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {groups.map(([type, label, list]) => (
            <details open key={type} className="group">
              <summary className="flex items-center gap-1.5 text-[13px] text-[#555c68] mb-2.5 font-medium list-none cursor-pointer select-none">
                <ChevronDown size={14} className="text-[#8f959e]" />
                <span>
                  {label} {list.length}
                </span>
              </summary>
              <div className="space-y-2">
                {list.map((d) => (
                  <div
                    key={d.id}
                    className="uu-card uu-card-row h-[64px] px-4 flex items-center justify-between gap-3 hover:border-[#cfd6e3] transition-colors"
                  >
                    <button
                      type="button"
                      onClick={() =>
                        type === "computer"
                          ? nav.navigate({ kind: "device", deviceId: d.id })
                          : setInfo(d)
                      }
                      className="flex items-center gap-3 min-w-0 flex-1 text-left"
                    >
                      <OsTile os={d.os} tablet={d.name.includes("iPad")} online={d.online} />
                      <span className="text-[14px] font-medium text-[#1f2329] truncate">
                        {d.name}
                      </span>
                      {d.isLocal && (
                        <span className="uu-tag-local px-1.5 py-0.5 rounded bg-[#e8f2ff] text-[#266eff] text-[11px] font-medium shrink-0">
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
                          <span className="uu-nav-ctrl-pill" title="被控中">
                            <Radio size={10} />
                            {ctrlCount}
                          </span>
                        ) : null;
                      })()}
                    </button>
                    <div className="flex items-center gap-1.5 shrink-0 text-[#555c68]">
                      <button
                        type="button"
                        title={`${d.name} 设备信息`}
                        aria-label={`${d.name} 设备信息`}
                        onClick={() => setInfo(d)}
                        className="w-7 h-7 rounded-full hover:bg-[#f2f4f7] inline-flex items-center justify-center"
                      >
                        <Info size={16} />
                      </button>
                      <button
                        type="button"
                        aria-label={`进入 ${d.name}`}
                        onClick={() =>
                          type === "computer"
                            ? nav.navigate({ kind: "device", deviceId: d.id })
                            : setInfo(d)
                        }
                        className="w-7 h-7 rounded-full hover:bg-[#f2f4f7] inline-flex items-center justify-center text-[#8f959e]"
                      >
                        <ChevronRight size={15} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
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
      // Real backend error already surfaced in toast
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
    <div className="uu-page max-w-[720px]">
      <div className="flex items-center justify-between gap-3 mb-5">
        <h1 className="uu-page-title text-[22px] font-bold">收藏设备</h1>
        <button
          type="button"
          disabled={favUnavailable}
          title={favUnavailable ? "收藏设备服务当前未启用" : undefined}
          onClick={() => {
            setCode("");
            setNote("");
            setOs("windows");
            setOpen(true);
          }}
          className="uu-btn inline-flex items-center gap-1.5 h-8 px-3.5 rounded-[6px] border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb]"
        >
          <Plus size={14} />
          添加收藏设备
        </button>
      </div>

      {favUnavailable && (
        <div
          role="status"
          className="uu-notice-banner mb-4 px-4 py-3 rounded-[8px] bg-[#f7f8fa] border border-[#eef0f4] text-[12.5px] text-[#555c68]"
        >
          收藏设备服务尚未在当前客户端启用，连接控制服务器后可自动同步收藏列表。
        </div>
      )}

      {ui.favoritesState.length === 0 ? (
        <div className="uu-card py-12 px-6 text-center text-[13px] text-[#8f959e]">
          暂无收藏设备，点击右上角「添加收藏设备」或从设备详情菜单收藏
        </div>
      ) : (
        <div className="space-y-2.5">
          {ui.favoritesState.map((f) => {
            const live = ui.getRawDevice(f.device_id);
            const isOnline = live
              ? live.status === "online" || live.status === "in_session"
              : false;
            const displayCode = f.nine_digit_code ? formatId(f.nine_digit_code) : f.device_id;
            const displayName = f.remark?.trim() || f.name;
            return (
              <div
                key={f.device_id}
                className="uu-card uu-card-row px-5 h-[66px] flex items-center justify-between gap-3"
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <OsTile os={f.os} online={isOnline || Boolean(f.nine_digit_code)} />
                  <div className="min-w-0">
                    <div className="text-[14px] font-medium text-[#1f2329] truncate">
                      {displayName}
                    </div>
                    <div className="mono text-[12px] text-[#8f959e] mt-0.5">{displayCode}</div>
                  </div>
                </div>
                <div className="flex items-center gap-2.5 shrink-0">
                  <button
                    type="button"
                    className="uu-btn h-8 px-4 rounded-[6px] border border-[#d8dde6] bg-white text-[13px] text-[#1f2329] hover:bg-[#f6f8fb]"
                    onClick={() => {
                      if (live && isOnline) {
                        nav.navigate({ kind: "device", deviceId: live.device_id });
                      } else {
                        nav.assist(displayCode);
                      }
                    }}
                  >
                    连接
                  </button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <button
                        type="button"
                        aria-label="更多操作"
                        className="w-7 h-7 rounded-[6px] hover:bg-[#f2f4f7] inline-flex items-center justify-center text-[#555c68]"
                      >
                        <MoreHorizontal size={16} />
                      </button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        onSelect={() => {
                          setEditingFav(f);
                          setEditNoteDraft(f.remark?.trim() || f.name);
                        }}
                      >
                        <Pencil size={14} />
                        编辑备注
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        disabled={removingId === f.device_id}
                        onSelect={() => void handleRemove(f)}
                      >
                        <StarOff size={14} />
                        取消收藏
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <Sheet title="添加收藏设备" open={open} close={() => setOpen(false)}>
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

      <Sheet
        title="编辑备注"
        open={Boolean(editingFav)}
        close={() => setEditingFav(null)}
      >
        <form className="form" onSubmit={(e) => void handleSaveEditRemark(e)}>
          <label>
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
