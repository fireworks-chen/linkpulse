import type {
  AssistCodeTicket,
  AssistDeviceIdentity,
  AuthSessionState,
  ClientLockStatus,
  DesktopPreferences,
  DeviceInfo,
  DiagnosticNotice,
  HostControlledSnapshot,
  HostRuntimeStatus,
  LanPairIncomingEvent,
  LocalHostState,
  NativeSessionDescriptor,
  PairedEngineClient,
  PartnerFavorite,
  PortForwardRule,
  QualityPreset,
  RemoteAuthPolicy,
  SessionGrant,
  TransferItem,
  TrustedHostRecord,
  WolExecutedEvent,
} from "../types";

export type UiRoute =
  | { kind: "device"; deviceId: string }
  | { kind: "all-devices" }
  | { kind: "start-assist" }
  | { kind: "favorites" }
  | { kind: "settings"; tab?: SettingsTab }
  | { kind: "session"; deviceId: string; viewOnly?: boolean; source?: UiRoute }
  | { kind: "port-forwarding" | "file-transfer" | "terminal"; deviceId: string; source?: UiRoute }
  | { kind: "mobile-preview" }
  | { kind: "login" };

export type SettingsTab = "general" | "security" | "keyboard" | "network";

export type ConnectionOverlayState =
  | null
  | {
      kind: "connecting" | "waiting-approval" | "enter-code" | "failed";
      device: MockDevice;
      viewOnly?: boolean;
      timeout?: boolean;
    }
  | { kind: "incoming-request"; device: MockDevice; sasCode: string };

export type Quality = "流畅" | "均衡" | "原画";
export interface Preferences {
  allowRemote: boolean;
  allowAssist: boolean;
  allowAccount: boolean;
  allowFiles: boolean;
  verification: "临时验证码" | "固定验证码" | "手动确认";
  code: string;
  customCode: string;
  autoStart: boolean;
  awake: boolean;
  update: boolean;
  wake: boolean;
  dragFile: boolean;
  detect: boolean;
  receivePath: string;
  closeAction: string;
  proxy: string;
  host: string;
  port: string;
  server: string;
  shortcuts: MockShortcutItem[];
  localKeys: MockShortcutItem[];
  winKey: string;
  altKey: string;
  lock: string;
}

export type MockOs = "macos" | "windows" | "ios" | "android";

export type ThemeMode = "light" | "dark";

export interface MockDevice {
  id: string;
  name: string;
  os: MockOs;
  category: "computer" | "mobile";
  online: boolean;
  isLocal?: boolean;
  ip: string;
  deviceCode: string;
  resolution: string;
  systemVersion: string;
  lastSeen: string;
  quality?: Quality;
  virtual?: boolean;
  apps?: { name: string; path: string; queued?: boolean }[];
}

export interface MockFavorite {
  id: string;
  deviceCode: string;
  note: string;
  os: MockOs;
  online: boolean;
}

export interface MockPortRule {
  id: string;
  name: string;
  localPort: number;
  targetHost: string;
  targetPort: number;
  enabled: boolean;
  status: "active" | "stopped" | "error";
}

export interface MockFileEntry {
  id: string;
  name: string;
  type: "folder" | "file";
  size: string;
  modified: string;
}

export interface MockTransferTask {
  id: string;
  fileName: string;
  direction: "upload" | "download";
  progress: number;
  speed: string;
  size: string;
  status: "transferring" | "done" | "paused";
}

export interface MockShortcutItem {
  id: string;
  label: string;
  keys: string[];
}

export interface MockNotification {
  id: string;
  title: string;
  description: string;
  time: string;
  unread: boolean;
}

export interface AppNavActions {
  prefs: Preferences;
  configure: (patch: Partial<Preferences>) => void;
  updateDevice: (id: string, patch: Partial<MockDevice>) => void;
  account: string;
  setAccount: (account: string) => void;
  incoming: "pending" | "control" | "watch" | null;
  setIncoming: (mode: AppNavActions["incoming"]) => void;
  target: (code: string) => MockDevice;
  assist: (code: string, wait?: boolean) => void;
  connected: (device: MockDevice, viewOnly?: boolean) => void;
  rules: Record<string, MockPortRule[]>;
  setRules: (id: string, rules: MockPortRule[]) => void;
  route: UiRoute;
  navigate: (next: UiRoute) => void;
  devices: MockDevice[];
  favorites: MockFavorite[];
  recentAssistIds: string[];
  theme: ThemeMode;
  setTheme: (next: ThemeMode) => void;
  openOverlay: (overlay: ConnectionOverlayState) => void;
  closeOverlay: () => void;
  overlay: ConnectionOverlayState;
  startConnectDevice: (device: MockDevice, opts?: { viewOnly?: boolean }) => void;
  addFavorite: (fav: Omit<MockFavorite, "id">) => void;
  removeFavorite: (id: string) => void;
  clearRecentAssist: () => void;
  removeRecentAssist: (code: string) => void;
}

// ---------------------------------------------------------------------------
// Wave 1 Frozen Reactive Store & Capabilities Gate Contracts (Additive Only)
// ---------------------------------------------------------------------------

export interface FeatureGate {
  enabled: boolean;
  reason: string | null;
}

export type CapabilityFeatureKey =
  | "remoteDesktop"
  | "viewOnly"
  | "virtualDisplay"
  | "sendSas"
  | "audio"
  | "terminal"
  | "portMapping"
  | "fileTransfer"
  | "fileUpload"
  | "fileDownload"
  | "dragDrop"
  | "hostSendFloat"
  | "clipboardRead"
  | "clipboardWrite"
  | "clipboardFiles";

export type CapabilitiesGateMap = Record<CapabilityFeatureKey, FeatureGate>;

export type SessionGrantLike = Pick<
  SessionGrant,
  "allowed_permissions" | "revoked" | "expires_at"
>;

export type SessionConnectionStage =
  | "idle"
  | "connecting"
  | "pairing"
  | "launching"
  | "streaming"
  | "presented"
  | "recovering"
  | "failed"
  | "ended";

export interface ActiveConnectionAttempt {
  attemptId: string;
  backendAttemptId: string | null;
  targetDeviceId: string;
  viewOnly: boolean;
  virtualDisplay: boolean;
  sessionId: string | null;
  stage: SessionConnectionStage;
  message: string;
  lastSeq: number;
  firstFramePresented: boolean;
  overlayVisible: boolean;
  error: string | null;
  startedAt: string;
  updatedAt: string;
}

export type SessionEventDropReason =
  | "stale_attempt"
  | "mismatched_attempt"
  | "stale_session"
  | "mismatched_session"
  | "duplicate_seq"
  | "out_of_order_seq"
  | "unsequenced_after_sequenced"
  | "no_active_session";

export type SessionEventApplyResult =
  | { accepted: true }
  | { accepted: false; reason: SessionEventDropReason };

export interface DesktopStoreSnapshot {
  runtime: "tauri" | "browser_preview";
  hydrated: boolean;
  loading: boolean;
  auth: AuthSessionState;
  authPolicy: RemoteAuthPolicy;
  qualityPreset: QualityPreset;
  devices: DeviceInfo[];
  localHost: LocalHostState;
  hostRuntimeStatus: HostRuntimeStatus | null;
  hostControlled: HostControlledSnapshot;
  /** True once `hostControlled` is backed by an authoritative push or `get_host_controlled_state` pull. */
  hostControlledAuthoritative: boolean;
  trustedHosts: TrustedHostRecord[];
  trustedClients: PairedEngineClient[];
  activeSession: NativeSessionDescriptor | null;
  activeGrant: SessionGrant | null;
  connection: ActiveConnectionAttempt | null;
  incomingLanPair: LanPairIncomingEvent | null;
  lastWolEvent: WolExecutedEvent | null;
  notices: DiagnosticNotice[];
  favorites: PartnerFavorite[];
  deviceRemarks: Record<string, string>;
  assistIdentity: AssistDeviceIdentity | null;
  assistTicket: AssistCodeTicket | null;
  desktopPrefs: DesktopPreferences | null;
  clientLock: ClientLockStatus | null;
  portForwardRules: Record<string, PortForwardRule[]>;
  transfers: TransferItem[];
  unavailableCommands: string[];
  lastError: string | null;
}
