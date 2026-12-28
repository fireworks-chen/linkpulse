import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { useToast } from "@pikoloo/darwin-ui";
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
  FolderOpen,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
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
import { CopyButton } from "../OsIcon";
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

const CONFLICT_OPTIONS: Array<{ value: ConflictPolicy; label: string }> = [
  { value: "rename", label: "同名重命名" },
  { value: "overwrite", label: "同名覆盖" },
  { value: "skip", label: "同名跳过" },
];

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
  modifiedAt?: string;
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
  if (!raw) return "--";
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return raw;
  try {
    return new Date(parsed).toLocaleString("zh-CN", {
      year: "numeric",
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

function formatEntryType(entry: RemoteDirEntry): string {
  if (entry.is_dir) return "文件夹";
  const dot = entry.name.lastIndexOf(".");
  if (dot > 0 && dot < entry.name.length - 1) {
    return `${entry.name.slice(dot + 1).toUpperCase()} 文件`;
  }
  return "文件";
}

function formatLocalFileType(fileName: string): string {
  const dot = fileName.lastIndexOf(".");
  if (dot > 0 && dot < fileName.length - 1) {
    return `${fileName.slice(dot + 1).toUpperCase()} 文件`;
  }
  return "文件";
}

// ---------------------------------------------------------------------------
// FileTransferPage Component (1:1 UU Remote Standalone Sub-Window Style)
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

  const localHostName = snapshot.localHost.device_name?.trim() || "本机电脑";

  // Local pane state (strict zero-mock: real user-staged paths & receive dir)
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
  const [remoteHistory, setRemoteHistory] = useState<string[]>([]);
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
  const [batchBusy, setBatchBusy] = useState(false);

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
        setRemoteError(formatErrorMessage(err));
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
    setRemoteHistory([]);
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

  function addStagedLocalPath(rawPath: string, sizeBytes?: number, modifiedAt?: string) {
    const trimmed = rawPath.trim();
    if (!trimmed) return;
    const name = trimmed.split(/[\\/]/).filter(Boolean).pop() ?? trimmed;
    const entry: StagedLocalFile = {
      id: generateTransferId(),
      name,
      localPath: trimmed,
      sizeBytes,
      modifiedAt,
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
      const modifiedIso =
        Number.isFinite(file.lastModified) && file.lastModified > 0
          ? new Date(file.lastModified).toISOString()
          : undefined;
      if (nativePath) {
        addStagedLocalPath(nativePath, file.size, modifiedIso);
      } else {
        missingNativePath = true;
        addStagedLocalPath(file.name, file.size, modifiedIso);
      }
    }
    if (missingNativePath && isTauri) {
      showToast("浏览器文件选择器未暴露完整绝对路径，请确认或补充本地完整路径后再上传。", {
        type: "warning",
      });
    }
  }

  function navigateRemoteTo(nextPath: string, pushHistory = true) {
    if (nextPath === remotePath) return;
    if (pushHistory) {
      setRemoteHistory((prev) => [...prev.slice(-19), remotePath]);
    }
    setSelectedRemotePath(null);
    setRemoteFilter("");
    setRemotePath(nextPath);
  }

  function navigateIntoFolder(entry: RemoteDirEntry) {
    try {
      const next = entry.path
        ? normalizeRelativeRemoteDir(entry.path)
        : joinRemotePath(remotePath, entry.name);
      navigateRemoteTo(next, true);
    } catch (err) {
      showToast(formatErrorMessage(err), { type: "error" });
    }
  }

  function navigateRemoteBack() {
    if (remoteHistory.length === 0) return;
    const prevPath = remoteHistory[remoteHistory.length - 1];
    setRemoteHistory((prev) => prev.slice(0, -1));
    setSelectedRemotePath(null);
    setRemoteFilter("");
    setRemotePath(prevPath);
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

  async function handleBatchPause() {
    const targets = queue.filter((t) => t.state === "active" || t.state === "pending");
    if (!targets.length || !isTauri || !gates.overall.enabled) return;
    setBatchBusy(true);
    try {
      const results = await Promise.allSettled(
        targets.map((item) => pauseFileTransferAction(bridge, item, gates))
      );
      for (const res of results) {
        if (res.status === "fulfilled") {
          setQueue((prev) => upsertTransferItem(prev, res.value));
        }
      }
    } finally {
      setBatchBusy(false);
    }
  }

  async function handleBatchResume() {
    const targets = queue.filter((t) => t.state === "paused");
    if (!targets.length || !isTauri || !gates.overall.enabled) return;
    setBatchBusy(true);
    try {
      const results = await Promise.allSettled(
        targets.map((item) => resumeFileTransferAction(bridge, item, gates))
      );
      for (const res of results) {
        if (res.status === "fulfilled") {
          setQueue((prev) => upsertTransferItem(prev, res.value));
        }
      }
    } finally {
      setBatchBusy(false);
    }
  }

  async function handleBatchCancel() {
    const targets = queue.filter(
      (t) => t.state === "active" || t.state === "pending" || t.state === "paused"
    );
    if (!targets.length || !isTauri) return;
    setBatchBusy(true);
    try {
      await Promise.allSettled(
        targets.map(async (item) => {
          await cancelFileTransferAction(bridge, item, "用户批量取消传输", gates);
          setQueue((prev) =>
            upsertTransferItem(prev, {
              ...item,
              state: "cancelled",
              error: "用户批量取消传输",
            })
          );
        })
      );
    } finally {
      setBatchBusy(false);
    }
  }

  function handleClearFinished() {
    setQueue((prev) =>
      prev.filter(
        (t) => t.state !== "completed" && t.state !== "cancelled" && t.state !== "failed"
      )
    );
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

  const activeSourceKindsCount = useMemo(
    () =>
      (Object.keys(sourceCounts) as TransferSourceKind[]).filter((k) => sourceCounts[k] > 0)
        .length,
    [sourceCounts]
  );

  const visibleQueue = useMemo(
    () =>
      sourceFilter === "all"
        ? queue
        : queue.filter((item) => item.source_kind === sourceFilter),
    [queue, sourceFilter]
  );

  const pausableCount = useMemo(
    () => queue.filter((t) => t.state === "active" || t.state === "pending").length,
    [queue]
  );
  const resumableCount = useMemo(
    () => queue.filter((t) => t.state === "paused").length,
    [queue]
  );
  const cancellableCount = useMemo(
    () =>
      queue.filter((t) => t.state === "active" || t.state === "pending" || t.state === "paused")
        .length,
    [queue]
  );
  const finishedCount = useMemo(
    () =>
      queue.filter(
        (t) => t.state === "completed" || t.state === "cancelled" || t.state === "failed"
      ).length,
    [queue]
  );

  const remoteSegments = useMemo(
    () => (remotePath ? remotePath.split("/").filter(Boolean) : []),
    [remotePath]
  );

  const canUploadSelected = gates.upload.enabled && Boolean(selectedLocal);
  const canDownloadSelected =
    gates.download.enabled && Boolean(selectedRemote && !selectedRemote.is_dir);

  return (
    <div className="uu-tool-window h-full min-h-0 flex flex-col gap-3.5 px-5 py-4 bg-[#f5f7fa] text-[#1f2329] overflow-hidden">
      {/* Clean Minimal Capability / Preview Gate Banner (only when restricted) */}
      {!isTauri && (
        <div
          role="status"
          className="rounded-lg border border-[#e5e7ec] bg-white px-3.5 py-2 text-[12px] text-[#555c68] flex items-center gap-2 shrink-0"
        >
          <AlertTriangle size={14} className="text-[#d97706] shrink-0" />
          <span>
            纯浏览器预览模式不支持读取本机文件系统、浏览远端目录或发起真实文件传输，请在 Tauri 桌面客户端中运行。
          </span>
        </div>
      )}

      {isTauri && !gates.overall.enabled && gates.overall.reason && (
        <div
          role="alert"
          className="rounded-lg border border-[#fecaca] bg-[#fef2f2] px-3.5 py-2 text-[12px] text-[#dc2626] flex items-center gap-2 shrink-0"
        >
          <ShieldAlert size={14} className="shrink-0" />
          <span>{gates.overall.reason}</span>
        </div>
      )}

      {isTauri && gates.overall.enabled && (!gates.upload.enabled || !gates.download.enabled) && (
        <div
          role="status"
          className="rounded-lg border border-[#e5e7ec] bg-white px-3.5 py-2 text-[12px] text-[#555c68] flex items-center gap-2 shrink-0"
        >
          <AlertTriangle size={14} className="text-[#d97706] shrink-0" />
          <span>
            {!gates.upload.enabled && gates.upload.reason}
            {!gates.upload.enabled && !gates.download.enabled ? " · " : ""}
            {!gates.download.enabled && gates.download.reason}
          </span>
        </div>
      )}

      {/* Dual-Pane Explorer Grid (1:1 UU Remote Proportions) */}
      <div className="uu-ft-grid flex-1 grid grid-cols-1 md:grid-cols-2 gap-4 min-h-0">
        {/* Left Column: Local Host */}
        <div className="flex flex-col min-h-0">
          <div className="uu-tool-header flex items-center justify-between gap-3 mb-2.5 p-0 border-0 bg-transparent shrink-0">
            <div className="flex items-center gap-2 min-w-0">
              <strong className="text-[18px] font-bold tracking-tight text-[#1f2329] truncate">
                {localHostName}
              </strong>
              <span className="uu-tag-local inline-flex items-center px-2 py-0.5 rounded bg-[#e8f2ff] text-[#266eff] text-[11.5px] font-medium shrink-0">
                本机
              </span>
            </div>
            <button
              type="button"
              className={`uu-btn inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md border text-[12.5px] font-medium shrink-0 transition-colors ${
                canUploadSelected
                  ? "uu-btn-primary bg-[#266eff] border-[#266eff] text-white hover:bg-[#1a5be6]"
                  : "border-[#d8dde6] bg-white text-[#8f959e]"
              }`}
              disabled={!canUploadSelected}
              title={
                !gates.upload.enabled
                  ? (gates.upload.reason ?? "当前会话未授予上传权限")
                  : "发送所选本机文件至远端当前目录"
              }
              onClick={() => void handleStartUpload()}
            >
              <span>发送</span>
              <ArrowRight size={13} />
            </button>
          </div>

          <section className="uu-card uu-ft-pane flex-1 flex flex-col bg-white border border-[#e5e7ec] rounded-lg overflow-hidden min-h-[220px]">
            {/* Local Toolbar: File Picker + Path Add + Search */}
            <div className="uu-ft-toolbar h-10 px-2.5 border-b border-[#eef0f4] flex items-center gap-1.5 shrink-0">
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
              <button
                type="button"
                className="uu-btn inline-flex items-center gap-1 h-7 px-2.5 rounded-md border border-[#dcdfe6] bg-white text-[12px] text-[#1f2329] hover:bg-[#f6f8fb] shrink-0"
                disabled={!gates.upload.enabled}
                onClick={() => fileInputRef.current?.click()}
                title="选择本地文件加入待发列表"
              >
                <FolderOpen size={13} />
                <span>选择文件</span>
              </button>
              <form
                className="flex items-center gap-1 flex-1 min-w-0"
                onSubmit={(e) => {
                  e.preventDefault();
                  addStagedLocalPath(localPathDraft);
                }}
              >
                <input
                  aria-label="本地待上传文件路径"
                  value={localPathDraft}
                  disabled={!gates.upload.enabled}
                  placeholder={
                    gates.upload.enabled
                      ? "输入本地绝对路径回车添加…"
                      : (gates.upload.reason ?? "上传不可用")
                  }
                  onChange={(e) => setLocalPathDraft(e.target.value)}
                  className="mono flex-1 min-w-0 h-7 px-2 rounded-md border border-[#dcdfe6] bg-white text-[12px] text-[#1f2329] placeholder:text-[#8f959e] focus:outline-none focus:border-[#266eff]"
                />
                <button
                  type="submit"
                  className="uu-btn-ghost w-7 h-7 rounded-md border border-[#dcdfe6] bg-white flex items-center justify-center text-[#555c68] hover:bg-[#f2f4f7] shrink-0"
                  disabled={!gates.upload.enabled || !localPathDraft.trim()}
                  title="添加到待发送列表"
                >
                  <Plus size={13} />
                </button>
              </form>
              <label className="hidden sm:flex items-center gap-1 h-7 px-2 rounded-md border border-[#eef0f4] bg-[#f7f8fa] text-[#8f959e] w-[112px] shrink-0">
                <Search size={12} />
                <input
                  value={localFilter}
                  placeholder="筛选"
                  onChange={(e) => setLocalFilter(e.target.value)}
                  className="w-full bg-transparent text-[12px] text-[#1f2329] placeholder:text-[#8f959e] focus:outline-none"
                />
              </label>
            </div>

            {/* Compact Receive Path Strip */}
            <div className="h-8 px-3 border-b border-[#eef0f4] bg-[#fafbfc] flex items-center gap-2 text-[11.5px] text-[#8f959e] shrink-0">
              <span className="shrink-0">接收路径</span>
              <input
                aria-label="本机接收目录"
                value={localReceiveDir}
                onChange={(e) => setLocalReceiveDir(e.target.value)}
                placeholder="~/Downloads/LinkPulse"
                className="mono flex-1 min-w-0 bg-transparent text-[11.5px] text-[#555c68] focus:outline-none focus:text-[#1f2329]"
              />
            </div>

            {/* Local Staged Files Table */}
            <div className="flex-1 overflow-auto min-h-0">
              <table className="uu-table w-full text-[12.5px] border-collapse">
                <thead className="sticky top-0 bg-[#fafbfc] text-[#8f959e] text-left border-b border-[#eef0f4]">
                  <tr>
                    <th className="py-2 pl-3 pr-2 font-normal">名称</th>
                    <th className="py-2 px-2 font-normal w-[132px]">修改日期</th>
                    <th className="py-2 px-2 font-normal w-[78px]">类型</th>
                    <th className="py-2 pl-2 pr-3 font-normal text-right w-[90px]">大小</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#f3f4f6]">
                  {visibleLocalFiles.map((f) => {
                    const selected = selectedLocalId === f.id;
                    return (
                      <tr
                        key={f.id}
                        aria-selected={selected}
                        onClick={() => setSelectedLocalId(f.id)}
                        onDoubleClick={() => void handleStartUpload(f)}
                        title={f.localPath}
                        className={`cursor-pointer transition-colors ${
                          selected ? "bg-[#e8f2ff] text-[#1f2329]" : "hover:bg-[#f5f8ff]"
                        }`}
                      >
                        <td className="py-2 pl-3 pr-2 font-medium text-[#1f2329] max-w-[180px]">
                          <div className="flex items-center gap-2 min-w-0">
                            <File size={14} className="text-[#555c68] shrink-0" />
                            <span className="truncate">{f.name}</span>
                          </div>
                        </td>
                        <td className="py-2 px-2 text-[#555c68] whitespace-nowrap">
                          {formatModifiedTime(f.modifiedAt)}
                        </td>
                        <td className="py-2 px-2 text-[#555c68] whitespace-nowrap">
                          {formatLocalFileType(f.name)}
                        </td>
                        <td className="py-2 pl-2 pr-3 text-right text-[#555c68] whitespace-nowrap">
                          <span className="inline-flex items-center gap-1.5">
                            <span className="mono">
                              {f.sizeBytes !== undefined ? formatByteSize(f.sizeBytes) : "--"}
                            </span>
                            <button
                              type="button"
                              aria-label={`移除 ${f.name}`}
                              title="从待发送列表移除"
                              onClick={(e) => {
                                e.stopPropagation();
                                setStagedLocalFiles((prev) =>
                                  prev.filter((item) => item.id !== f.id)
                                );
                                if (selectedLocalId === f.id) setSelectedLocalId(null);
                              }}
                              className="w-4 h-4 rounded hover:bg-[#e5e7eb] inline-flex items-center justify-center text-[#8f959e] hover:text-[#1f2329]"
                            >
                              <X size={11} />
                            </button>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {!visibleLocalFiles.length && (
                <p className="empty py-10 px-4 text-center text-[12px] text-[#8f959e]">
                  {isTauri
                    ? gates.upload.enabled
                      ? "暂无待发送文件，点击「选择文件」或输入本机绝对路径添加"
                      : (gates.upload.reason ?? "当前会话未授予上传权限")
                    : "纯浏览器预览模式不读取本机文件"}
                </p>
              )}
            </div>
          </section>
        </div>

        {/* Right Column: Remote Device */}
        <div className="flex flex-col min-h-0">
          <div className="uu-tool-header flex items-center justify-between gap-3 mb-2.5 p-0 border-0 bg-transparent shrink-0">
            <button
              type="button"
              className={`uu-btn inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md border text-[12.5px] font-medium shrink-0 transition-colors ${
                canDownloadSelected
                  ? "uu-btn-primary bg-[#266eff] border-[#266eff] text-white hover:bg-[#1a5be6]"
                  : "border-[#d8dde6] bg-white text-[#8f959e]"
              }`}
              disabled={!canDownloadSelected}
              title={
                !gates.download.enabled
                  ? (gates.download.reason ?? "当前会话未授予下载权限")
                  : "发送所选远端文件至本机接收路径"
              }
              onClick={() => void handleStartDownload()}
            >
              <ArrowLeft size={13} />
              <span>发送</span>
            </button>
            <div className="flex items-center gap-2 min-w-0">
              <span className="uu-tag-remote inline-flex items-center px-2 py-0.5 rounded bg-[#e6f7f1] text-[#0d9f6e] text-[11.5px] font-medium shrink-0">
                远端
              </span>
              <strong className="text-[18px] font-bold tracking-tight text-[#1f2329] truncate">
                {device.name}
              </strong>
            </div>
          </div>

          <section className="uu-card uu-ft-pane flex-1 flex flex-col bg-white border border-[#e5e7ec] rounded-lg overflow-hidden min-h-[220px]">
            {/* Remote Toolbar: ← ↑ ↻ | Path Breadcrumb | Search */}
            <div className="uu-ft-toolbar h-10 px-2.5 border-b border-[#eef0f4] flex items-center gap-1 text-[#555c68] shrink-0">
              <button
                type="button"
                title="返回上一目录"
                aria-label="返回上一目录"
                disabled={remoteHistory.length === 0 || !gates.browse.enabled}
                onClick={navigateRemoteBack}
                className="uu-btn-ghost w-7 h-7 rounded-md flex items-center justify-center hover:bg-[#f2f4f7] shrink-0"
              >
                <ArrowLeft size={14} />
              </button>
              <button
                type="button"
                title="上一级目录"
                aria-label="上一级目录"
                disabled={!remotePath || !gates.browse.enabled}
                onClick={() => navigateRemoteTo(parentRemotePath(remotePath), true)}
                className="uu-btn-ghost w-7 h-7 rounded-md flex items-center justify-center hover:bg-[#f2f4f7] shrink-0"
              >
                <ArrowUp size={14} />
              </button>
              <button
                type="button"
                title="刷新远端目录"
                aria-label="刷新远端目录"
                disabled={!gates.browse.enabled || loadingRemote}
                onClick={() => void loadRemoteDir(remotePath)}
                className="uu-btn-ghost w-7 h-7 rounded-md flex items-center justify-center hover:bg-[#f2f4f7] shrink-0"
              >
                <RefreshCw size={13} className={loadingRemote ? "animate-spin" : ""} />
              </button>
              <span className="w-px h-4 bg-[#e5e7ec] mx-0.5 shrink-0" />

              {/* Remote Path Breadcrumb */}
              <div
                className="flex items-center gap-1 flex-1 min-w-0 h-7 px-2 rounded-md border border-[#dcdfe6] bg-white text-[12px] text-[#1f2329] overflow-hidden"
                title={remotePath ? `根目录 / ${remotePath}` : "根目录"}
              >
                <button
                  type="button"
                  disabled={!remotePath || !gates.browse.enabled}
                  onClick={() => navigateRemoteTo("", true)}
                  className="hover:text-[#266eff] shrink-0 disabled:opacity-100"
                >
                  根目录
                </button>
                {remoteSegments.map((seg, idx) => {
                  const target = remoteSegments.slice(0, idx + 1).join("/");
                  const isLast = idx === remoteSegments.length - 1;
                  return (
                    <span key={target} className="inline-flex items-center gap-1 min-w-0">
                      <span className="text-[#8f959e]">/</span>
                      <button
                        type="button"
                        disabled={isLast || !gates.browse.enabled}
                        onClick={() => navigateRemoteTo(target, true)}
                        className={`truncate disabled:opacity-100 ${
                          isLast ? "font-medium text-[#1f2329]" : "text-[#555c68] hover:text-[#266eff]"
                        }`}
                      >
                        {seg}
                      </button>
                    </span>
                  );
                })}
              </div>

              <label className="hidden sm:flex items-center gap-1 h-7 px-2 rounded-md border border-[#eef0f4] bg-[#f7f8fa] text-[#8f959e] w-[112px] shrink-0">
                <Search size={12} />
                <input
                  value={remoteFilter}
                  placeholder="筛选"
                  onChange={(e) => setRemoteFilter(e.target.value)}
                  className="w-full bg-transparent text-[12px] text-[#1f2329] placeholder:text-[#8f959e] focus:outline-none"
                />
              </label>
            </div>

            {remoteError && (
              <div
                role="alert"
                className="px-3 py-1.5 text-[12px] text-[#dc2626] bg-[#fef2f2] border-b border-[#fecaca] shrink-0"
              >
                {remoteError}
              </div>
            )}

            {/* Remote Directory Entries Table */}
            <div className="flex-1 overflow-auto min-h-0">
              <table className="uu-table w-full text-[12.5px] border-collapse">
                <thead className="sticky top-0 bg-[#fafbfc] text-[#8f959e] text-left border-b border-[#eef0f4]">
                  <tr>
                    <th className="py-2 pl-3 pr-2 font-normal">名称</th>
                    <th className="py-2 px-2 font-normal w-[132px]">修改日期</th>
                    <th className="py-2 px-2 font-normal w-[78px]">类型</th>
                    <th className="py-2 pl-2 pr-3 font-normal text-right w-[84px]">大小</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#f3f4f6]">
                  {visibleRemoteEntries.map((entry) => {
                    const selected = selectedRemotePath === entry.path;
                    const Icon = entry.is_dir
                      ? Folder
                      : entry.name.toLowerCase().endsWith(".pdf")
                        ? FileText
                        : File;
                    return (
                      <tr
                        key={entry.path || entry.name}
                        tabIndex={0}
                        aria-selected={selected}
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
                        className={`cursor-pointer transition-colors ${
                          selected ? "bg-[#e8f2ff] text-[#1f2329]" : "hover:bg-[#f5f8ff]"
                        }`}
                      >
                        <td className="py-2 pl-3 pr-2 font-medium text-[#1f2329] max-w-[180px]">
                          <div className="flex items-center gap-2 min-w-0">
                            <Icon
                              size={15}
                              className={entry.is_dir ? "text-[#3b82f6] shrink-0" : "text-[#555c68] shrink-0"}
                              fill={entry.is_dir ? "#bfdbfe" : "none"}
                            />
                            <span className="truncate">{entry.name}</span>
                          </div>
                        </td>
                        <td className="py-2 px-2 text-[#555c68] whitespace-nowrap">
                          {formatModifiedTime(entry.modified_at)}
                        </td>
                        <td className="py-2 px-2 text-[#555c68] whitespace-nowrap">
                          {formatEntryType(entry)}
                        </td>
                        <td className="py-2 pl-2 pr-3 text-right mono text-[#555c68] whitespace-nowrap">
                          {entry.is_dir ? "--" : formatByteSize(entry.size_bytes)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {!visibleRemoteEntries.length && (
                <p className="empty py-10 px-4 text-center text-[12px] text-[#8f959e]">
                  {loadingRemote
                    ? "正在读取远端目录…"
                    : !isTauri
                      ? "纯浏览器预览模式无法浏览远端文件系统"
                      : !gates.browse.enabled
                        ? (gates.browse.reason ?? "当前无权浏览远端目录")
                        : "当前远端目录为空"}
                </p>
              )}
            </div>
          </section>
        </div>
      </div>

      {/* Bottom Transfer Queue Card (1:1 UU Remote — ZERO VIP Banner!) */}
      <section className="uu-card uu-ft-queue h-[220px] flex flex-col bg-white border border-[#e5e7ec] rounded-lg overflow-hidden shrink-0">
        <div className="min-h-[40px] px-4 py-1.5 border-b border-[#eef0f4] flex items-center justify-between gap-3 flex-wrap shrink-0">
          <div className="flex items-center gap-2.5 flex-wrap">
            <strong className="text-[13.5px] font-semibold text-[#1f2329]">
              传输列表{queue.length > 0 ? ` (${visibleQueue.length})` : ""}
            </strong>
            <select
              aria-label="同名文件冲突策略"
              value={conflictPolicy}
              onChange={(e) => setConflictPolicy(e.target.value as ConflictPolicy)}
              className="h-6 px-2 rounded border border-[#dcdfe6] bg-white text-[11.5px] text-[#555c68] focus:outline-none focus:border-[#266eff]"
            >
              {CONFLICT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            {/* Unified 4-Source Filter Pills (shown when multiple sources are active) */}
            {activeSourceKindsCount > 1 && (
              <div className="flex items-center gap-1 flex-wrap">
                <button
                  type="button"
                  onClick={() => setSourceFilter("all")}
                  className={`px-2 h-6 rounded text-[11px] border transition-colors ${
                    sourceFilter === "all"
                      ? "border-[#266eff] bg-[#e8f2ff] text-[#266eff] font-medium"
                      : "border-[#e5e7ec] bg-white text-[#555c68] hover:bg-[#f7f8fa]"
                  }`}
                >
                  全部 ({queue.length})
                </button>
                {(Object.keys(TRANSFER_SOURCE_META) as TransferSourceKind[])
                  .filter((kind) => sourceCounts[kind] > 0)
                  .map((kind) => (
                    <button
                      key={kind}
                      type="button"
                      title={TRANSFER_SOURCE_META[kind].description}
                      onClick={() => setSourceFilter(kind)}
                      className={`px-2 h-6 rounded text-[11px] border transition-colors ${
                        sourceFilter === kind
                          ? "border-[#266eff] bg-[#e8f2ff] text-[#266eff] font-medium"
                          : "border-[#e5e7ec] bg-white text-[#555c68] hover:bg-[#f7f8fa]"
                      }`}
                    >
                      {TRANSFER_SOURCE_META[kind].shortLabel} ({sourceCounts[kind]})
                    </button>
                  ))}
              </div>
            )}
          </div>

          <div className="flex items-center gap-3.5 text-[12px] text-[#555c68] shrink-0">
            <button
              type="button"
              disabled={!isTauri || !gates.overall.enabled || pausableCount === 0 || batchBusy}
              onClick={() => void handleBatchPause()}
              className="inline-flex items-center gap-1 hover:text-[#1f2329] disabled:text-[#b8bec8]"
            >
              <Pause size={12} />
              <span>全部暂停</span>
            </button>
            <button
              type="button"
              disabled={!isTauri || !gates.overall.enabled || resumableCount === 0 || batchBusy}
              onClick={() => void handleBatchResume()}
              className="inline-flex items-center gap-1 hover:text-[#1f2329] disabled:text-[#b8bec8]"
            >
              <Play size={12} />
              <span>全部开始</span>
            </button>
            <button
              type="button"
              disabled={!isTauri || cancellableCount === 0 || batchBusy}
              onClick={() => void handleBatchCancel()}
              className="inline-flex items-center gap-1 hover:text-[#dc2626] disabled:text-[#b8bec8]"
            >
              <X size={13} />
              <span>全部取消</span>
            </button>
            <button
              type="button"
              disabled={finishedCount === 0}
              onClick={handleClearFinished}
              className="inline-flex items-center gap-1 hover:text-[#1f2329] disabled:text-[#b8bec8]"
            >
              <Trash2 size={12} />
              <span>清除完结任务</span>
            </button>
            <button
              type="button"
              title="刷新传输列表"
              aria-label="刷新传输列表"
              disabled={loadingQueue || (isTauri && !gates.overall.enabled)}
              onClick={() => void loadQueue()}
              className="inline-flex items-center justify-center w-6 h-6 rounded hover:bg-[#f2f4f7] text-[#555c68] disabled:text-[#b8bec8]"
            >
              <RefreshCw size={12} className={loadingQueue ? "animate-spin" : ""} />
            </button>
          </div>
        </div>

        {queueError && (
          <div
            role="alert"
            className="px-4 py-1.5 text-[12px] text-[#dc2626] bg-[#fef2f2] border-b border-[#fecaca] flex items-center gap-2 shrink-0"
          >
            <ShieldAlert size={13} />
            <span>{queueError}</span>
          </div>
        )}

        <div className="flex-1 overflow-auto min-h-0">
          <table className="uu-table w-full text-[12px] border-collapse">
            <thead className="sticky top-0 bg-[#fafbfc] text-[#8f959e] text-left border-b border-[#eef0f4]">
              <tr>
                <th className="py-1.5 pl-4 pr-2 font-normal w-[24%]">名称</th>
                <th className="py-1.5 px-2 font-normal w-[22%]">状态</th>
                <th className="py-1.5 px-2 font-normal w-[14%]">大小</th>
                <th className="py-1.5 px-2 font-normal w-[16%]">发送路径</th>
                <th className="py-1.5 px-2 font-normal w-[16%]">接收路径</th>
                <th className="py-1.5 pl-2 pr-4 font-normal text-right w-[8%]">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f3f4f6]">
              {visibleQueue.map((item) => {
                const pct = computeTransferPercent(item);
                const sourceMeta =
                  TRANSFER_SOURCE_META[item.source_kind] ?? TRANSFER_SOURCE_META.file_manager;
                const stateMeta = TRANSFER_STATE_META[item.state] ?? TRANSFER_STATE_META.pending;
                const busy = Boolean(busyTransferIds[item.transfer_id]);
                const isTerminal =
                  item.state === "completed" ||
                  item.state === "cancelled" ||
                  item.state === "failed";
                const canPauseOrResume =
                  isTauri &&
                  !busy &&
                  (item.state === "active" ||
                    item.state === "pending" ||
                    item.state === "paused");
                const sendPath =
                  item.direction === "upload" ? item.local_path : item.remote_path;
                const recvPath =
                  item.direction === "upload" ? item.remote_path : item.local_path;

                return (
                  <tr key={item.transfer_id} className="hover:bg-[#fafbfc]">
                    <td className="py-2 pl-4 pr-2 max-w-[220px]">
                      <div className="flex items-center gap-1.5 min-w-0">
                        {item.direction === "upload" ? (
                          <Upload size={13} className="text-[#266eff] shrink-0" />
                        ) : (
                          <ArrowDownToLine size={13} className="text-[#0d9f6e] shrink-0" />
                        )}
                        <span
                          className="font-medium text-[#1f2329] truncate"
                          title={item.file_name}
                        >
                          {item.file_name}
                        </span>
                        <span
                          title={sourceMeta.description}
                          className="inline-flex items-center px-1.5 py-0.5 rounded bg-[#f2f4f7] text-[#555c68] text-[10.5px] shrink-0"
                        >
                          {sourceMeta.label}
                        </span>
                      </div>
                    </td>

                    <td className="py-2 px-2">
                      <div className="flex flex-col gap-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`font-medium ${
                              stateMeta.tone === "success"
                                ? "text-[#16a34a]"
                                : stateMeta.tone === "error"
                                  ? "text-[#dc2626]"
                                  : stateMeta.tone === "warning"
                                    ? "text-[#d97706]"
                                    : stateMeta.tone === "active"
                                      ? "text-[#266eff]"
                                      : "text-[#555c68]"
                            }`}
                          >
                            {stateMeta.label}
                          </span>
                          {!isTerminal && (
                            <span className="mono text-[11px] text-[#8f959e]">{pct}%</span>
                          )}
                        </div>
                        {!isTerminal && (
                          <progress value={pct} max={100} className="w-full max-w-[140px] h-1" />
                        )}
                        {item.state === "completed" && item.sha256 && (
                          <span
                            className="inline-flex items-center gap-1 text-[11px] text-[#16a34a] mono"
                            title={`SHA-256 校验通过: ${item.sha256}`}
                          >
                            <CheckCircle2 size={11} />
                            <span>{item.sha256.slice(0, 12)}…</span>
                            <CopyButton text={item.sha256} title="复制完整 SHA-256" />
                          </span>
                        )}
                        {item.state === "cancelled" && (
                          <span className="text-[11px] text-[#d97706] truncate max-w-[180px]">
                            {item.error || "用户已取消传输"}
                          </span>
                        )}
                        {item.state === "failed" && (
                          <span className="text-[11px] text-[#dc2626] truncate max-w-[180px]">
                            {item.error || "传输中断或校验失败"}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-2 px-2 mono text-[#555c68] whitespace-nowrap">
                      {formatByteSize(item.transferred_bytes)} / {formatByteSize(item.total_bytes)}
                    </td>

                    <td className="py-2 px-2 mono text-[#555c68] max-w-[150px]">
                      <span className="block truncate" title={sendPath}>
                        {sendPath}
                      </span>
                    </td>

                    <td className="py-2 px-2 mono text-[#555c68] max-w-[150px]">
                      <span className="block truncate" title={recvPath}>
                        {recvPath}
                      </span>
                    </td>

                    <td className="py-2 pl-2 pr-4 text-right whitespace-nowrap">
                      {!isTerminal ? (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            title={item.state === "paused" ? "继续传输" : "暂停传输"}
                            aria-label={item.state === "paused" ? "继续传输" : "暂停传输"}
                            disabled={!canPauseOrResume}
                            onClick={() => void handlePauseOrResume(item)}
                            className="w-6 h-6 rounded hover:bg-[#eef0f4] inline-flex items-center justify-center text-[#555c68] hover:text-[#1f2329]"
                          >
                            {item.state === "paused" ? <Play size={12} /> : <Pause size={12} />}
                          </button>
                          <button
                            type="button"
                            title="取消传输"
                            aria-label="取消传输"
                            disabled={!isTauri || busy}
                            onClick={() => void handleCancel(item)}
                            className="w-6 h-6 rounded hover:bg-[#fee2e2] inline-flex items-center justify-center text-[#555c68] hover:text-[#dc2626]"
                          >
                            <X size={13} />
                          </button>
                        </div>
                      ) : (
                        <span className="text-[#b8bec8]">--</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!visibleQueue.length && (
            <p className="empty py-8 text-center text-[12.5px] text-[#b8bec8]">
              {loadingQueue ? "正在加载传输列表…" : "暂无传输任务"}
            </p>
          )}
        </div>
      </section>
    </div>
  );
}

export default FileTransferPage;
