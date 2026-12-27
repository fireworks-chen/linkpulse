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
