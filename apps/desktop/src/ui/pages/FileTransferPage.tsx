import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { Button, Input, useToast } from "@pikoloo/darwin-ui";
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  CheckCircle2,
  File,
  FileText,
  Folder,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
  X,
} from "lucide-react";
import {
  isTauriBridgeError,
  tauriBridge,
  type DesktopBridge,
} from "../../lib/tauriBridge";
import type {
  ConflictPolicy,
  HostCapabilities,
  RemoteDirEntry,
  SessionGrant,
  TransferItem,
  TransferRequest,
  TransferSourceKind,
  TransferState,
} from "../../types";
import { CopyButton, IconButton, Segment, Status } from "../OsIcon";
import { capabilitiesGate, desktopStore, useDesktopStore, type DesktopStore } from "../store";
import type {
  AppNavActions,
  FeatureGate,
  MockDevice,
  SessionGrantLike,
} from "../types";
import { formatByteSize } from "./SessionToolsPages";

// ---------------------------------------------------------------------------
// Frozen Unified Source Metadata, State Labels, and Pure Helpers
// ---------------------------------------------------------------------------

export const TRANSFER_EVENT_NAMES = [
  "linkpulse://transfer-event",
  "linkpulse://transfer-updated",
] as const;

export const TRANSFER_SOURCE_META: Record<
  TransferSourceKind,
  { label: string; shortLabel: string; description: string }
> = {
  file_manager: {
    label: "文件管理页",
    shortLabel: "文件管理页",
    description: "通过双栏文件管理页发起",
  },
  window_drop: {
    label: "主控 GPU 窗口拖入",
    shortLabel: "GPU 窗口拖入",
    description: "拖入原生 GPU 远控窗口发起",
  },
  host_send_float: {
    label: "被控发送浮窗",
    shortLabel: "被控发送浮窗",
    description: "由被控端发送浮窗拖入发起",
  },
  clipboard_file: {
    label: "剪贴板文件",
    shortLabel: "剪贴板文件",
    description: "由双向剪贴板复制粘贴文件发起",
  },
};

export const TRANSFER_STATE_META: Record<
  TransferState,
  { label: string; tone: "neutral" | "active" | "warning" | "success" | "error" }
> = {
  pending: { label: "等待中", tone: "neutral" },
  active: { label: "传输中", tone: "active" },
  paused: { label: "已暂停", tone: "warning" },
  completed: { label: "已完成", tone: "success" },
  cancelled: { label: "已取消", tone: "warning" },
  failed: { label: "失败", tone: "error" },
};

const CONFLICT_LABELS: Record<ConflictPolicy, string> = {
  rename: "重命名",
  overwrite: "覆盖",
  skip: "跳过",
};

const CONFLICT_BY_LABEL: Record<string, ConflictPolicy> = {
  重命名: "rename",
  覆盖: "overwrite",
  跳过: "skip",
};

export interface FileTransferPageProps {
  device: MockDevice;
  nav: AppNavActions;
  store?: DesktopStore;
  bridge?: DesktopBridge;
  hostCapabilities?: HostCapabilities | null;
  sessionGrant?: SessionGrantLike | null;
  initialRemoteEntries?: RemoteDirEntry[];
  initialQueue?: TransferItem[];
}

export interface FileTransferGateSet {
  runtime: "tauri" | "browser_preview";
  browse: FeatureGate;
  upload: FeatureGate;
  download: FeatureGate;
  dragDrop: FeatureGate;
  hostSendFloat: FeatureGate;
  clipboardFiles: FeatureGate;
  overall: FeatureGate;
}

interface StagedLocalFile {
  id: string;
  name: string;
  localPath: string;
  sizeBytes?: number;
}

function formatErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "文件传输操作失败，请稍后重试";
}

function generateTransferId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `tr-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

function resolveEffectiveGrant(
  deviceId: string,
  snapshotGrant: SessionGrant | null,
  overrideGrant?: SessionGrantLike | null
): SessionGrantLike | null {
  if (overrideGrant !== undefined) return overrideGrant;
  if (!snapshotGrant) return null;
  if (
    snapshotGrant.target_device_id &&
    deviceId &&
    snapshotGrant.target_device_id !== deviceId
  ) {
    return null;
  }
  return snapshotGrant;
}

export function computeTransferPercent(
  item: Pick<TransferItem, "transferred_bytes" | "total_bytes" | "state">
): number {
  if (item.state === "completed") return 100;
  if (!Number.isFinite(item.total_bytes) || item.total_bytes <= 0) return 0;
  const pct = Math.round((item.transferred_bytes / item.total_bytes) * 100);
  return Math.min(100, Math.max(0, pct));
}

export function normalizeRelativeRemoteDir(remotePath: string): string {
  const normalized = remotePath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!normalized || normalized === ".") return "";
  const segments = normalized.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (segments.some((seg) => seg === "..")) {
    throw new Error("非法远端路径片段，已拒绝路径穿越请求");
  }
  return segments.join("/");
}

/**
 * Strictly extracts the relative parent directory of a remote file entry path
 * (e.g. `"/Documents/report.pdf"` -> `"Documents"`, `"/report.pdf"` -> `""`).
 * Returns `null` only when `entryPath` is empty/absent so callers can fall back to `remotePath`.
 */
export function parentDirOf(entryPath: string | null | undefined): string | null {
  if (!entryPath) return null;
  const trimmed = entryPath.trim();
  if (!trimmed) return null;
  const normalized = trimmed.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!normalized) return null;
  const segments = normalized.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (segments.some((seg) => seg === "..")) {
    throw new Error("非法远端路径片段，已拒绝路径穿越请求");
  }
  if (segments.length <= 1) return "";
  return segments.slice(0, -1).join("/");
}

export function parentRemotePath(remotePath: string): string {
  const normalized = remotePath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!normalized) return "";
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) return "";
  return normalized.slice(0, idx);
}

export function buildDownloadTransferRequest(
  entry: RemoteDirEntry,
  currentRemotePath: string,
  localReceiveDir: string,
  conflictPolicy: ConflictPolicy,
  transferId: string = generateTransferId()
): TransferRequest {
  if (entry.is_dir) {
    throw new Error("暂不支持直接下载目录，请进入目录后选择文件");
  }
  const cleanName = entry.name.trim();
  if (
    !cleanName ||
    cleanName === "." ||
    cleanName === ".." ||
    cleanName.includes("/") ||
    cleanName.includes("\\")
  ) {
    throw new Error("非法远端文件名，已拒绝下载请求");
  }
  const remoteDir =
    parentDirOf(entry.path) ?? normalizeRelativeRemoteDir(currentRemotePath);
  return {
    transfer_id: transferId,
    direction: "download",
    source_kind: "file_manager",
    local_path: joinLocalPath(localReceiveDir, cleanName),
    remote_dir: remoteDir,
    remote_name: cleanName,
    conflict_policy: conflictPolicy,
  };
}

export function joinRemotePath(baseDir: string, segment: string): string {
  const cleanSeg = segment.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!cleanSeg) return baseDir.replace(/\\/g, "/").replace(/\/+$/g, "");
  const parts = cleanSeg.split("/");
  if (parts.some((p) => p === ".." || p === ".")) {
    throw new Error("非法远端路径片段，已拒绝路径穿越请求");
  }
  const cleanBase = baseDir.replace(/\\/g, "/").replace(/\/+$/g, "");
  return cleanBase ? `${cleanBase}/${cleanSeg}` : cleanSeg;
}

export function joinLocalPath(baseDir: string, fileName: string): string {
  const parts = fileName.split(/[\\/]+/).filter(Boolean);
  const leaf = parts[parts.length - 1] ?? "";
  if (!leaf || leaf === "." || leaf === "..") {
    throw new Error("非法文件名，已拒绝本地保存路径");
  }
  const trimmedBase = baseDir.trim().replace(/[\\/]+$/g, "");
  if (!trimmedBase) return leaf;
  const sep = trimmedBase.includes("\\") ? "\\" : "/";
  return `${trimmedBase}${sep}${leaf}`;
}

export function upsertTransferItem(
  queue: readonly TransferItem[],
  incoming: TransferItem
): TransferItem[] {
  const idx = queue.findIndex((item) => item.transfer_id === incoming.transfer_id);
  if (idx === -1) {
    return [incoming, ...queue];
  }
  return queue.map((item, i) => (i === idx ? { ...item, ...incoming } : item));
}

function isTransferItemLike(value: unknown): value is TransferItem {
  if (!value || typeof value !== "object") return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.transfer_id === "string" &&
    typeof rec.direction === "string" &&
    typeof rec.file_name === "string" &&
    typeof rec.state === "string"
  );
}

export function normalizeTransferEventPayload(payload: unknown): TransferItem | null {
  if (!payload || typeof payload !== "object") return null;
  if (isTransferItemLike(payload)) return payload;
  const rec = payload as Record<string, unknown>;
  if (isTransferItemLike(rec.item)) return rec.item;
  if (isTransferItemLike(rec.transfer)) return rec.transfer;
  return null;
}

export function resolveFileTransferGates(
  isTauri: boolean,
  hostCaps: HostCapabilities | null | undefined,
  grant: SessionGrantLike | null | undefined,
  nowMs?: number
): FileTransferGateSet {
  if (!isTauri) {
    const previewDenied: FeatureGate = {
      enabled: false,
      reason: "纯浏览器预览模式不支持真实文件浏览与传输，请在 Tauri 桌面客户端中运行",
    };
    return {
      runtime: "browser_preview",
      browse: previewDenied,
      upload: previewDenied,
      download: previewDenied,
      dragDrop: previewDenied,
      hostSendFloat: previewDenied,
      clipboardFiles: previewDenied,
      overall: previewDenied,
    };
  }
  const map = capabilitiesGate(hostCaps, grant, nowMs !== undefined ? { nowMs } : undefined);
  return {
    runtime: "tauri",
    browse: map.fileTransfer,
    upload: map.fileUpload,
    download: map.fileDownload,
    dragDrop: map.dragDrop,
    hostSendFloat: map.hostSendFloat,
    clipboardFiles: map.clipboardFiles,
    overall: map.fileTransfer,
  };
}

export async function startFileTransferAction(
  bridge: DesktopBridge,
  targetDeviceId: string,
  request: TransferRequest,
  gates: FileTransferGateSet
): Promise<TransferItem> {
  if (gates.runtime !== "tauri") {
    throw new Error(
      gates.overall.reason ?? "纯浏览器预览模式不支持真实文件传输，请在桌面客户端中运行"
    );
  }
  const dirGate = request.direction === "upload" ? gates.upload : gates.download;
  if (!dirGate.enabled) {
    throw new Error(
      dirGate.reason ??
        (request.direction === "upload"
          ? "当前会话未授予文件上传权限"
          : "当前会话未授予文件下载权限")
    );
  }
  if (!request.local_path.trim()) {
    throw new Error("请先指定有效的本地文件路径");
  }
  if (request.remote_dir.startsWith("/") || request.remote_dir.startsWith("\\")) {
    throw new Error("远端目录不能以根斜杠开头，已拒绝绝对路径请求");
  }
  if (request.remote_dir.split(/[\\/]/).some((seg) => seg === "..")) {
    throw new Error("远端目标路径包含非法相对段 (..)，已拒绝传输");
  }
  if (request.remote_name !== undefined && request.remote_name !== null) {
    const cleanRemoteName = request.remote_name.trim();
    if (
      !cleanRemoteName ||
      cleanRemoteName === "." ||
      cleanRemoteName === ".." ||
      cleanRemoteName.includes("/") ||
      cleanRemoteName.includes("\\")
    ) {
      throw new Error("远端文件名包含非法路径字符，已拒绝传输");
    }
  }
  return bridge.fileTransferStart(targetDeviceId, request);
}

export async function pauseFileTransferAction(
  bridge: DesktopBridge,
  item: TransferItem,
  gates: FileTransferGateSet
): Promise<TransferItem> {
  if (gates.runtime !== "tauri") {
    throw new Error("纯浏览器预览模式不支持暂停传输任务");
  }
  if (!gates.overall.enabled) {
    throw new Error(gates.overall.reason ?? "当前会话未授予文件传输权限");
  }
  if (item.state !== "active" && item.state !== "pending") {
    throw new Error("仅等待中或传输中的任务可以暂停");
  }
  return bridge.fileTransferPause(item.transfer_id);
}

export async function resumeFileTransferAction(
  bridge: DesktopBridge,
  item: TransferItem,
  gates: FileTransferGateSet
): Promise<TransferItem> {
  if (gates.runtime !== "tauri") {
    throw new Error("纯浏览器预览模式不支持继续传输任务");
  }
  const dirGate = item.direction === "upload" ? gates.upload : gates.download;
  if (!dirGate.enabled) {
    throw new Error(dirGate.reason ?? "当前会话未授予文件传输权限");
  }
  if (item.state !== "paused") {
    throw new Error("仅已暂停的任务可以继续");
  }
  return bridge.fileTransferResume(item.transfer_id);
}

export async function cancelFileTransferAction(
  bridge: DesktopBridge,
  item: TransferItem,
  reason: string | null,
  gates: FileTransferGateSet
): Promise<void> {
  if (gates.runtime !== "tauri") {
    throw new Error("纯浏览器预览模式不支持取消真实传输任务");
  }
  await bridge.fileTransferCancel(item.transfer_id, reason);
}

function formatModifiedTime(raw?: string | null): string {
  if (!raw) return "—";
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return raw;
  try {
    return new Date(parsed).toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  } catch {
    return raw;
  }
}

// ---------------------------------------------------------------------------
// FileTransferPage Component
// ---------------------------------------------------------------------------

export function FileTransferPage({
  device,
  nav,
  store = desktopStore,
  bridge = tauriBridge,
  hostCapabilities,
  sessionGrant,
  initialRemoteEntries,
  initialQueue,
}: FileTransferPageProps) {
  const snapshot = useDesktopStore(store);
  const isTauri = bridge.isTauriRuntime();
  const { showToast } = useToast();

  const resolvedHostCaps =
    hostCapabilities !== undefined
      ? hostCapabilities
      : snapshot.hostRuntimeStatus?.capabilities ?? null;
  const resolvedGrant = resolveEffectiveGrant(device.id, snapshot.activeGrant, sessionGrant);
  const gates = useMemo(
    () => resolveFileTransferGates(isTauri, resolvedHostCaps, resolvedGrant),
    [isTauri, resolvedHostCaps, resolvedGrant]
  );

  // Local pane state (no mock files; real user-selected paths & receive dir)
  const [localReceiveDir, setLocalReceiveDir] = useState(
    () => snapshot.desktopPrefs?.receive_dir || nav.prefs.receivePath || "~/Downloads/LinkPulse"
  );
  const [localPathDraft, setLocalPathDraft] = useState("");
  const [stagedLocalFiles, setStagedLocalFiles] = useState<StagedLocalFile[]>([]);
  const [selectedLocalId, setSelectedLocalId] = useState<string | null>(null);
  const [localFilter, setLocalFilter] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Remote pane state (real fileTransferListDir)
  const [remotePath, setRemotePath] = useState("");
  const [remoteEntries, setRemoteEntries] = useState<RemoteDirEntry[]>(
    initialRemoteEntries ?? []
  );
  const [selectedRemotePath, setSelectedRemotePath] = useState<string | null>(null);
  const [remoteFilter, setRemoteFilter] = useState("");
  const [loadingRemote, setLoadingRemote] = useState(false);
  const [remoteError, setRemoteError] = useState<string | null>(null);

  // Unified transfer queue state (real fileTransferListQueue + linkpulse://transfer-event)
  const [queue, setQueue] = useState<TransferItem[]>(initialQueue ?? []);
  const [loadingQueue, setLoadingQueue] = useState(false);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [conflictPolicy, setConflictPolicy] = useState<ConflictPolicy>("rename");
  const [sourceFilter, setSourceFilter] = useState<"all" | TransferSourceKind>("all");
  const [busyTransferIds, setBusyTransferIds] = useState<Record<string, boolean>>({});

  const selectedLocal = useMemo(
    () => stagedLocalFiles.find((f) => f.id === selectedLocalId) ?? null,
    [selectedLocalId, stagedLocalFiles]
  );

  const selectedRemote = useMemo(
    () => remoteEntries.find((e) => e.path === selectedRemotePath) ?? null,
    [remoteEntries, selectedRemotePath]
  );

  const loadRemoteDir = useCallback(
    async (targetPath: string) => {
      if (!gates.browse.enabled) {
        setRemoteEntries(initialRemoteEntries ?? []);
        return;
      }
      setLoadingRemote(true);
      setRemoteError(null);
      try {
        const entries = await bridge.fileTransferListDir(device.id, targetPath);
        setRemoteEntries(entries);
      } catch (err) {
        const msg = formatErrorMessage(err);
        setRemoteError(msg);
      } finally {
        setLoadingRemote(false);
      }
    },
    [bridge, device.id, gates.browse.enabled, initialRemoteEntries]
  );

  const loadQueue = useCallback(async () => {
    if (!isTauri && initialQueue !== undefined) return;
    if (isTauri && !gates.overall.enabled) return;
    setLoadingQueue(true);
    setQueueError(null);
    try {
      const items = await bridge.fileTransferListQueue(device.id);
      setQueue(items);
    } catch (err) {
      if (isTauriBridgeError(err) && err.code === "command_unavailable") {
        setQueueError(err.message);
      } else {
        setQueueError(formatErrorMessage(err));
      }
    } finally {
      setLoadingQueue(false);
    }
  }, [bridge, device.id, gates.overall.enabled, initialQueue, isTauri]);

  useEffect(() => {
    setRemotePath("");
    setSelectedRemotePath(null);
    setRemoteError(null);
  }, [device.id]);

  useEffect(() => {
    if (initialRemoteEntries !== undefined) return;
    if (!gates.browse.enabled) {
      setRemoteEntries([]);
      return;
    }
    void loadRemoteDir(remotePath);
  }, [gates.browse.enabled, initialRemoteEntries, loadRemoteDir, remotePath]);

  useEffect(() => {
    if (initialQueue !== undefined) return;
    void loadQueue();
  }, [initialQueue, loadQueue]);

  // Subscribe to real-time unified transfer queue events from Rust host/controller runtime.
  useEffect(() => {
    if (!isTauri) return;
    let cancelled = false;
    const unlisteners: UnlistenFn[] = [];

    const setup = async () => {
      const settled = await Promise.allSettled(
        TRANSFER_EVENT_NAMES.map((eventName) =>
          listen<unknown>(eventName, (evt) => {
            if (cancelled) return;
            const item = normalizeTransferEventPayload(evt.payload);
            if (!item) return;
            setQueue((prev) => upsertTransferItem(prev, item));
            if (item.state === "completed" && item.direction === "upload") {
              void loadRemoteDir(remotePath);
            }
          })
        )
      );
      for (const res of settled) {
        if (res.status === "fulfilled") {
          if (cancelled) {
            res.value();
          } else {
            unlisteners.push(res.value);
          }
        }
      }
    };

    void setup();
    return () => {
      cancelled = true;
      for (const fn of unlisteners) {
        try {
          fn();
        } catch {
          // Ignore already removed listener.
        }
      }
    };
  }, [isTauri, loadRemoteDir, remotePath]);

  function addStagedLocalPath(rawPath: string, sizeBytes?: number) {
    const trimmed = rawPath.trim();
    if (!trimmed) return;
    const name = trimmed.split(/[\\/]/).filter(Boolean).pop() ?? trimmed;
    const entry: StagedLocalFile = {
      id: generateTransferId(),
      name,
      localPath: trimmed,
      sizeBytes,
    };
    setStagedLocalFiles((prev) => [
      entry,
      ...prev.filter((item) => item.localPath !== trimmed),
    ]);
    setSelectedLocalId(entry.id);
    setLocalPathDraft("");
  }

  function handleLocalFilePicker(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    let missingNativePath = false;
    for (const file of Array.from(fileList)) {
      const nativePath = (file as File & { path?: string }).path;
      if (nativePath) {
        addStagedLocalPath(nativePath, file.size);
      } else {
        missingNativePath = true;
        addStagedLocalPath(file.name, file.size);
      }
    }
    if (missingNativePath && isTauri) {
      showToast("浏览器文件选择器未暴露完整绝对路径，请确认或补充本地完整路径后再上传。", {
        type: "warning",
      });
    }
  }

  async function handleStartUpload(file: StagedLocalFile | null = selectedLocal) {
    if (!file) return;
    let normalizedDir: string;
    try {
      normalizedDir = normalizeRelativeRemoteDir(remotePath);
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
      return;
    }
    const req: TransferRequest = {
      transfer_id: generateTransferId(),
      direction: "upload",
      source_kind: "file_manager",
      local_path: file.localPath,
      remote_dir: normalizedDir,
      conflict_policy: conflictPolicy,
    };
    try {
      const created = await startFileTransferAction(bridge, device.id, req, gates);
      setQueue((prev) => upsertTransferItem(prev, created));
      setQueueError(null);
      showToast(`已加入上传队列：${created.file_name}`, { type: "info" });
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
    }
  }

  async function handleStartDownload(entry: RemoteDirEntry | null = selectedRemote) {
    if (!entry || entry.is_dir) return;
    let req: TransferRequest;
    try {
      req = buildDownloadTransferRequest(
        entry,
        remotePath,
        localReceiveDir,
        conflictPolicy
      );
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
      return;
    }
    try {
      const created = await startFileTransferAction(bridge, device.id, req, gates);
      setQueue((prev) => upsertTransferItem(prev, created));
      setQueueError(null);
      showToast(`已加入下载队列：${created.file_name}`, { type: "info" });
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
    }
  }

  async function handlePauseOrResume(item: TransferItem) {
    setBusyTransferIds((prev) => ({ ...prev, [item.transfer_id]: true }));
    try {
      const updated =
        item.state === "paused"
          ? await resumeFileTransferAction(bridge, item, gates)
          : await pauseFileTransferAction(bridge, item, gates);
      setQueue((prev) => upsertTransferItem(prev, updated));
      setQueueError(null);
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
    } finally {
      setBusyTransferIds((prev) => ({ ...prev, [item.transfer_id]: false }));
    }
  }

  async function handleCancel(item: TransferItem) {
    setBusyTransferIds((prev) => ({ ...prev, [item.transfer_id]: true }));
    try {
      await cancelFileTransferAction(bridge, item, "用户取消传输", gates);
      setQueue((prev) =>
        upsertTransferItem(prev, {
          ...item,
          state: "cancelled",
          error: "用户取消传输",
        })
      );
      setQueueError(null);
    } catch (err) {
      const msg = formatErrorMessage(err);
      setQueueError(msg);
      showToast(msg, { type: "error" });
    } finally {
      setBusyTransferIds((prev) => ({ ...prev, [item.transfer_id]: false }));
    }
  }

  function navigateIntoFolder(entry: RemoteDirEntry) {
    try {
      const next = entry.path
        ? normalizeRelativeRemoteDir(entry.path)
        : joinRemotePath(remotePath, entry.name);
      setSelectedRemotePath(null);
      setRemoteFilter("");
      setRemotePath(next);
    } catch (err) {
      showToast(formatErrorMessage(err), { type: "error" });
    }
  }

  const visibleLocalFiles = useMemo(
    () =>
      stagedLocalFiles.filter((f) =>
        f.name.toLowerCase().includes(localFilter.trim().toLowerCase())
      ),
    [localFilter, stagedLocalFiles]
  );

  const visibleRemoteEntries = useMemo(
    () =>
      remoteEntries.filter((entry) =>
        entry.name.toLowerCase().includes(remoteFilter.trim().toLowerCase())
      ),
    [remoteEntries, remoteFilter]
  );

  const sourceCounts = useMemo(() => {
    const counts: Record<TransferSourceKind, number> = {
      file_manager: 0,
      window_drop: 0,
      host_send_float: 0,
      clipboard_file: 0,
    };
    for (const item of queue) {
      if (item.source_kind in counts) {
        counts[item.source_kind] += 1;
      }
    }
    return counts;
  }, [queue]);

  const visibleQueue = useMemo(
    () =>
      sourceFilter === "all"
        ? queue
        : queue.filter((item) => item.source_kind === sourceFilter),
    [queue, sourceFilter]
  );

  return (
    <div className="page tools">
      {/* Runtime & Capabilities Header */}
      <div className="between mb-4 flex-wrap gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <Status
            online={isTauri && gates.overall.enabled && device.online}
            label={
              isTauri
                ? gates.overall.enabled
                  ? `Tauri 桌面通道就绪 · ${device.name}`
                  : "文件传输权限受限"
                : "纯浏览器预览模式"
            }
          />
          <span className="text-[11px] text-muted-foreground flex items-center gap-2 flex-wrap">
            <span>上传: {gates.upload.enabled ? "已授" : "禁用"}</span>
            <span>·</span>
            <span>下载: {gates.download.enabled ? "已授" : "禁用"}</span>
            <span>·</span>
            <span>GPU 窗口拖入: {gates.dragDrop.enabled ? "可用" : "未启"}</span>
            <span>·</span>
            <span>被控发送浮窗: {gates.hostSendFloat.enabled ? "可用" : "未启"}</span>
            <span>·</span>
            <span>剪贴板文件: {gates.clipboardFiles.enabled ? "可用" : "未启"}</span>
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span className="meta">同名策略</span>
          <Segment
            value={CONFLICT_LABELS[conflictPolicy]}
            items={["重命名", "覆盖", "跳过"] as const}
            onChange={(label) => setConflictPolicy(CONFLICT_BY_LABEL[label] ?? "rename")}
          />
        </div>
      </div>

      {!isTauri && (
        <div
          role="status"
          className="mb-4 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-700 dark:text-amber-300 flex items-center gap-2"
        >
          <AlertTriangle size={15} />
          <span>
            纯浏览器预览模式不支持读取本机文件系统、浏览远端目录或发起真实文件传输，请在 Tauri 桌面客户端中运行。
          </span>
        </div>
      )}

      {isTauri && !gates.overall.enabled && gates.overall.reason && (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-600 dark:text-red-400 flex items-center gap-2"
        >
          <ShieldAlert size={15} />
          <span>{gates.overall.reason}</span>
        </div>
      )}

      {isTauri && gates.overall.enabled && (!gates.upload.enabled || !gates.download.enabled) && (
        <div
          role="status"
          className="mb-4 rounded-xl border border-border bg-card px-4 py-2.5 text-xs text-muted-foreground flex items-center gap-2"
        >
          <AlertTriangle size={14} />
          <span>
            {!gates.upload.enabled && gates.upload.reason}
            {!gates.download.enabled && gates.download.reason}
          </span>
        </div>
      )}

      {/* Dual-Pane File Browser */}
      <div className="browsers">
        {/* Left Pane: Local Host Files */}
        <section className="browser-pane flex flex-col">
          <div className="between">
            <b className="truncate">本机（待上传 / 接收目录）</b>
            <label>
              <Search size={13} />
              <input
                value={localFilter}
                placeholder="筛选本机项"
                onChange={(e) => setLocalFilter(e.target.value)}
              />
            </label>
          </div>
          <div className="path">
            <span className="shrink-0">接收目录</span>
            <input
              aria-label="本机接收目录"
              className="mono text-xs bg-transparent flex-1 min-w-0"
              value={localReceiveDir}
              onChange={(e) => setLocalReceiveDir(e.target.value)}
              placeholder="~/Downloads/LinkPulse"
            />
          </div>
          <form
            className="flex items-center gap-1.5 px-2.5 py-2 border-b border-border"
            onSubmit={(e) => {
              e.preventDefault();
              addStagedLocalPath(localPathDraft);
            }}
          >
            <Input
              aria-label="本地待上传文件路径"
              value={localPathDraft}
              disabled={!gates.upload.enabled}
              placeholder={
                gates.upload.enabled
                  ? "输入本机绝对路径后回车加入待发列表…"
                  : (gates.upload.reason ?? "上传功能当前不可用")
              }
              onChange={(e) => setLocalPathDraft(e.target.value)}
              className="mono text-xs"
            />
            <Button
              type="submit"
              size="sm"
              variant="secondary"
              disabled={!gates.upload.enabled || !localPathDraft.trim()}
              title="加入待上传列表"
            >
              <Plus size={13} />
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                handleLocalFilePicker(e.currentTarget.files);
                e.currentTarget.value = "";
              }}
            />
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={!gates.upload.enabled}
              onClick={() => fileInputRef.current?.click()}
              title="选择本地文件"
            >
              选择
            </Button>
          </form>
          <div className="file-row">
            <span>待发送文件</span>
            <span>大小</span>
            <span>操作</span>
          </div>
          {visibleLocalFiles.map((f) => (
            <button
              key={f.id}
              type="button"
              className="file-row"
              aria-pressed={selectedLocalId === f.id}
              onClick={() => setSelectedLocalId(f.id)}
              onDoubleClick={() => void handleStartUpload(f)}
              title={f.localPath}
            >
              <span>
                <File size={15} />
                <span className="truncate">{f.name}</span>
              </span>
              <span>{f.sizeBytes !== undefined ? formatByteSize(f.sizeBytes) : "—"}</span>
              <span
                className="text-right text-muted-foreground hover:text-foreground"
                onClick={(e) => {
                  e.stopPropagation();
                  setStagedLocalFiles((prev) => prev.filter((item) => item.id !== f.id));
                  if (selectedLocalId === f.id) setSelectedLocalId(null);
                }}
              >
                移除
              </span>
            </button>
          ))}
          {!visibleLocalFiles.length && (
            <p className="empty text-xs">
              {isTauri
                ? gates.upload.enabled
                  ? "暂无待上传文件。输入本地路径、点击「选择」或直接拖拽至原生 GPU 窗口发起传输。"
                  : (gates.upload.reason ?? "当前会话未授予上传权限")
                : "纯浏览器预览模式不读取本机文件"}
            </p>
          )}
        </section>

        {/* Center Transfer Action Strip */}
        <div className="transfer-buttons">
          <IconButton
            title={
              !gates.upload.enabled
                ? (gates.upload.reason ?? "无上传权限")
                : "上传所选本地文件至远端当前目录"
            }
            icon={ArrowRight}
            disabled={!gates.upload.enabled || !selectedLocal}
            onClick={() => void handleStartUpload()}
          />
          <IconButton
            title={
              !gates.download.enabled
                ? (gates.download.reason ?? "无下载权限")
                : "下载所选远端文件到本机接收目录"
            }
            icon={ArrowLeft}
            disabled={!gates.download.enabled || !selectedRemote || selectedRemote.is_dir}
            onClick={() => void handleStartDownload()}
          />
        </div>

        {/* Right Pane: Remote Device Directory */}
        <section className="browser-pane flex flex-col">
          <div className="between">
            <b className="truncate">{device.name}（远端目录）</b>
            <label>
              <Search size={13} />
              <input
                value={remoteFilter}
                placeholder="筛选远端项"
                onChange={(e) => setRemoteFilter(e.target.value)}
              />
            </label>
          </div>
          <div className="path">
            <IconButton
              title="上一级目录"
              disabled={!remotePath || !gates.browse.enabled}
              icon={ArrowUp}
              onClick={() => {
                setSelectedRemotePath(null);
                setRemotePath(parentRemotePath(remotePath));
              }}
            />
            <span className="mono truncate flex-1">
              根目录{remotePath ? ` / ${remotePath}` : ""}
            </span>
            <IconButton
              title="刷新远端目录"
              disabled={!gates.browse.enabled || loadingRemote}
              icon={RefreshCw}
              onClick={() => void loadRemoteDir(remotePath)}
            />
          </div>
          <div className="file-row">
            <span>名称</span>
            <span>大小</span>
            <span>修改时间</span>
          </div>
          {remoteError && (
            <div className="px-3 py-2 text-xs text-red-600 dark:text-red-400 border-b border-border">
              {remoteError}
            </div>
          )}
          {visibleRemoteEntries.map((entry) => {
            const Icon = entry.is_dir
              ? Folder
              : entry.name.toLowerCase().endsWith(".pdf")
                ? FileText
                : File;
            return (
              <button
                key={entry.path || entry.name}
                type="button"
                className="file-row"
                aria-pressed={selectedRemotePath === entry.path}
                onClick={() => setSelectedRemotePath(entry.path)}
                onDoubleClick={() =>
                  entry.is_dir
                    ? navigateIntoFolder(entry)
                    : void handleStartDownload(entry)
                }
                onKeyDown={(e) => {
                  if (e.key === "Enter" && entry.is_dir) {
                    navigateIntoFolder(entry);
                  }
                }}
              >
                <span>
                  <Icon size={16} fill={entry.is_dir ? "#57bffa" : "none"} />
                  <span className="truncate">{entry.name}</span>
                </span>
                <span>{entry.is_dir ? "—" : formatByteSize(entry.size_bytes)}</span>
                <span>{formatModifiedTime(entry.modified_at)}</span>
              </button>
            );
          })}
          {!visibleRemoteEntries.length && (
            <p className="empty text-xs">
              {loadingRemote
                ? "正在读取远端目录…"
                : !isTauri
                  ? "纯浏览器预览模式无法浏览远端文件系统"
                  : !gates.browse.enabled
                    ? (gates.browse.reason ?? "当前无权浏览远端目录")
                    : "当前远端目录为空"}
            </p>
          )}
        </section>
      </div>

      {/* Unified Transfer Queue Section (All 4 Entry Sources) */}
      <div className="section-line between flex-wrap gap-2">
        <div className="flex items-center gap-3 flex-wrap">
          <h2>统一传输队列　{visibleQueue.length}</h2>
          <div className="flex items-center gap-1 flex-wrap">
            <button
              type="button"
              className={`px-2 py-0.5 rounded-md text-xs border ${
                sourceFilter === "all"
                  ? "border-primary bg-secondary text-on-secondary font-medium"
                  : "border-border text-muted-foreground"
              }`}
              onClick={() => setSourceFilter("all")}
            >
              全部 ({queue.length})
            </button>
            {(Object.keys(TRANSFER_SOURCE_META) as TransferSourceKind[]).map((kind) => (
              <button
                key={kind}
                type="button"
                className={`px-2 py-0.5 rounded-md text-xs border ${
                  sourceFilter === kind
                    ? "border-primary bg-secondary text-on-secondary font-medium"
                    : "border-border text-muted-foreground"
                }`}
                onClick={() => setSourceFilter(kind)}
                title={TRANSFER_SOURCE_META[kind].description}
              >
                {TRANSFER_SOURCE_META[kind].label} ({sourceCounts[kind]})
              </button>
            ))}
          </div>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="link text-xs"
            disabled={loadingQueue || (isTauri && !gates.overall.enabled)}
            onClick={() => void loadQueue()}
          >
            刷新队列
          </button>
          <button
            type="button"
            className="link text-xs"
            onClick={() =>
              setQueue((prev) =>
                prev.filter(
                  (t) => t.state !== "completed" && t.state !== "cancelled" && t.state !== "failed"
                )
              )
            }
          >
            清理已结束
          </button>
        </div>
      </div>

      {queueError && (
        <div
          role="alert"
          className="mb-3 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-red-600 dark:text-red-400 flex items-center gap-2"
        >
          <ShieldAlert size={14} />
          <span>{queueError}</span>
        </div>
      )}

      <div className="grouped">
        {!visibleQueue.length && (
          <p className="empty text-xs">
            {loadingQueue ? "正在加载统一传输队列…" : "暂无传输任务"}
          </p>
        )}
        {visibleQueue.map((item) => {
          const pct = computeTransferPercent(item);
          const sourceMeta =
            TRANSFER_SOURCE_META[item.source_kind] ?? TRANSFER_SOURCE_META.file_manager;
          const stateMeta = TRANSFER_STATE_META[item.state] ?? TRANSFER_STATE_META.pending;
          const busy = Boolean(busyTransferIds[item.transfer_id]);
          const isTerminal =
            item.state === "completed" || item.state === "cancelled" || item.state === "failed";
          const canPauseOrResume =
            isTauri &&
            !busy &&
            (item.state === "active" || item.state === "pending" || item.state === "paused");

          return (
            <div key={item.transfer_id} className="px-4 py-3 flex flex-col gap-2">
              <div className="between gap-3 flex-wrap">
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  {item.direction === "upload" ? (
                    <Upload size={15} className="text-primary shrink-0" />
                  ) : (
                    <ArrowDownToLine size={15} className="text-primary shrink-0" />
                  )}
                  <span className="font-medium truncate" title={item.file_name}>
                    {item.file_name}
                  </span>
                  <span
                    className="inline-flex items-center rounded-md border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground shrink-0"
                    title={sourceMeta.description}
                  >
                    {sourceMeta.label}
                  </span>
                  <span className="text-[11px] text-muted-foreground shrink-0">
                    {item.direction === "upload" ? "上传" : "下载"}
                  </span>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <span className="mono text-xs text-muted-foreground">
                    {formatByteSize(item.transferred_bytes)} / {formatByteSize(item.total_bytes)}
                  </span>
                  <span
                    className={`text-xs font-medium ${
                      stateMeta.tone === "success"
                        ? "text-emerald-600 dark:text-emerald-400"
                        : stateMeta.tone === "error"
                          ? "text-red-600 dark:text-red-400"
                          : stateMeta.tone === "warning"
                            ? "text-amber-600 dark:text-amber-400"
                            : "text-muted-foreground"
                    }`}
                  >
                    {stateMeta.label}
                  </span>
                  {!isTerminal && (
                    <>
                      <IconButton
                        title={item.state === "paused" ? "继续传输" : "暂停传输"}
                        icon={item.state === "paused" ? Play : Pause}
                        disabled={!canPauseOrResume}
                        onClick={() => void handlePauseOrResume(item)}
                      />
                      <IconButton
                        title="取消传输"
                        icon={X}
                        disabled={!isTauri || busy}
                        onClick={() => void handleCancel(item)}
                      />
                    </>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-3">
                <progress value={pct} max={100} className="flex-1 h-1.5" />
                <small className="mono w-9 text-right">{pct}%</small>
              </div>

              <div className="between gap-2 flex-wrap text-[11px] text-muted-foreground">
                <span className="mono truncate" title={`${item.local_path} → ${item.remote_path}`}>
                  {item.local_path} → {item.remote_path}
                </span>

                {item.state === "completed" && item.sha256 && (
                  <span
                    className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 mono"
                    title={`SHA-256 校验通过: ${item.sha256}`}
                  >
                    <CheckCircle2 size={12} />
                    SHA-256: {item.sha256.slice(0, 12)}…
                    <CopyButton text={item.sha256} title="复制完整 SHA-256" />
                  </span>
                )}

                {item.state === "cancelled" && (
                  <span className="text-amber-600 dark:text-amber-400">
                    取消原因：{item.error || "用户已取消传输"}
                  </span>
                )}

                {item.state === "failed" && (
                  <span className="text-red-600 dark:text-red-400">
                    失败原因：{item.error || "传输中断或校验失败"}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default FileTransferPage;
