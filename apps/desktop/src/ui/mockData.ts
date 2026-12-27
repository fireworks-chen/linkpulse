import type {
  MockDevice,
  MockFavorite,
  MockFileEntry,
  MockNotification,
  MockPortRule,
  MockShortcutItem,
  MockTransferTask,
} from "./types";

export const INITIAL_MOCK_DEVICES: MockDevice[] = [
  {
    id: "mac-mini",
    name: "工作室的 Mac mini",
    os: "macos",
    category: "computer",
    online: true,
    ip: "192.168.1.36",
    deviceCode: "641 730 578",
    resolution: "3840 × 2160 · 120Hz",
    systemVersion: "macOS 15.3",
    lastSeen: "在线",
  },
  {
    id: "macbook-pro",
    name: "MacBook Pro",
    os: "macos",
    category: "computer",
    online: true,
    isLocal: true,
    ip: "192.168.1.20",
    deviceCode: "418 902 115",
    resolution: "3024 × 1964 · 120Hz",
    systemVersion: "macOS 15.3",
    lastSeen: "本机在线",
  },
  {
    id: "home-pc",
    name: "家里的台式机",
    os: "windows",
    category: "computer",
    online: false,
    ip: "192.168.1.88",
    deviceCode: "529 314 780",
    resolution: "2560 × 1440 · 144Hz",
    systemVersion: "Windows 11 24H2",
    lastSeen: "昨天 23:40",
  },
  {
    id: "office-pc",
    name: "办公室电脑",
    os: "windows",
    category: "computer",
    online: false,
    ip: "10.12.8.42",
    deviceCode: "790 451 206",
    resolution: "1920 × 1080 · 60Hz",
    systemVersion: "Windows 11 23H2",
    lastSeen: "3 天前",
  },
  {
    id: "iphone-16",
    name: "iPhone 16 Pro",
    os: "ios",
    category: "mobile",
    online: true,
    ip: "192.168.1.54",
    deviceCode: "203 881 947",
    resolution: "1179 × 2556",
    systemVersion: "iOS 18.4",
    lastSeen: "在线",
  },
  {
    id: "ipad-air",
    name: "iPad Air",
    os: "ios",
    category: "mobile",
    online: false,
    ip: "192.168.1.61",
    deviceCode: "316 540 822",
    resolution: "1640 × 2360",
    systemVersion: "iPadOS 18.4",
    lastSeen: "2 小时前",
  },
];

export const INITIAL_FAVORITES: MockFavorite[] = [
  {
    id: "fav-1",
    deviceCode: "812 114 668",
    note: "客户的电脑",
    os: "windows",
    online: true,
  },
  {
    id: "fav-2",
    deviceCode: "305 927 441",
    note: "设计部 iMac",
    os: "macos",
    online: true,
  },
  {
    id: "fav-3",
    deviceCode: "771 206 093",
    note: "测试机 Win11",
    os: "windows",
    online: false,
  },
];

export const INITIAL_RECENT_ASSIST_IDS: string[] = [
  "812 114 668",
  "305 927 441",
  "771 206 093",
  "459 330 128",
];

export const INITIAL_PORT_RULES: MockPortRule[] = [
  {
    id: "rule-1",
    name: "网站调试",
    localPort: 18100,
    targetHost: "192.168.1.36",
    targetPort: 8080,
    enabled: true,
    status: "active",
  },
  {
    id: "rule-2",
    name: "本地数据库",
    localPort: 15432,
    targetHost: "127.0.0.1",
    targetPort: 5432,
    enabled: false,
    status: "stopped",
  },
  {
    id: "rule-3",
    name: "SSH 隧道",
    localPort: 2222,
    targetHost: "127.0.0.1",
    targetPort: 22,
    enabled: true,
    status: "active",
  },
];

export const LOCAL_MOCK_FILES: MockFileEntry[] = [
  { id: "l-1", name: "项目资料", type: "folder", size: "—", modified: "今天 10:15" },
  { id: "l-2", name: "设计稿.sketch", type: "file", size: "48.2 MB", modified: "今天 09:42" },
  { id: "l-3", name: "接口文档_v2.pdf", type: "file", size: "3.4 MB", modified: "昨天 18:20" },
  { id: "l-4", name: "项目录屏.mp4", type: "file", size: "126.8 MB", modified: "12月24日" },
  { id: "l-5", name: "release-notes.md", type: "file", size: "14 KB", modified: "12月22日" },
];

export const REMOTE_MOCK_FILES: MockFileEntry[] = [
  { id: "r-1", name: "设计归档", type: "folder", size: "—", modified: "今天 09:20" },
  { id: "r-2", name: "Builds", type: "folder", size: "—", modified: "昨天 21:05" },
  { id: "r-3", name: "产品需求文档.md", type: "file", size: "86 KB", modified: "昨天 18:45" },
  { id: "r-4", name: "交互说明_v2.pdf", type: "file", size: "6.1 MB", modified: "12月24日" },
  { id: "r-5", name: "build_release.sh", type: "file", size: "4.2 KB", modified: "12月21日" },
];

export const INITIAL_TRANSFER_TASKS: MockTransferTask[] = [
  {
    id: "tx-1",
    fileName: "设计稿.sketch",
    direction: "upload",
    progress: 82,
    speed: "12.4 MB/s",
    size: "48.2 MB",
    status: "transferring",
  },
  {
    id: "tx-2",
    fileName: "交互说明_v2.pdf",
    direction: "download",
    progress: 100,
    speed: "已完成",
    size: "6.1 MB",
    status: "done",
  },
];

export const DEFAULT_SHORTCUTS: MockShortcutItem[] = [
  { id: "mouse-lock", label: "使用被控端鼠标 / 解锁鼠标", keys: ["Ctrl", "Alt", "Enter"] },
  { id: "privacy-off", label: "被控时解除防窥模式", keys: ["Ctrl", "Alt", "P"] },
  { id: "prev-screen", label: "切换上一个屏幕", keys: ["Ctrl", "Alt", "←"] },
  { id: "next-screen", label: "切换下一个屏幕", keys: ["Ctrl", "Alt", "→"] },
  { id: "fullscreen", label: "远控窗口全屏 / 窗口化", keys: ["Ctrl", "Alt", "F"] },
  { id: "floating-ball", label: "显示 / 隐藏悬浮球", keys: ["Ctrl", "Alt", "G"] },
  { id: "mini-window", label: "进入 / 退出小窗模式", keys: ["Ctrl", "Alt", "U"] },
  { id: "view-control", label: "切换观看 / 操控模式", keys: ["Alt", "Shift", "V"] },
  { id: "toolbar", label: "显示 / 隐藏工具栏", keys: ["Ctrl", "\\"] },
  { id: "annotation", label: "开关批注", keys: ["Alt", "Shift", "D"] },
  { id: "cad", label: "发送 Ctrl+Alt+Delete", keys: [] },
];

export const INITIAL_NOTIFICATIONS: MockNotification[] = [
  {
    id: "n-1",
    title: "工作室的 Mac mini 已上线",
    description: "检测到同一账号设备在线，可直接进入桌面。",
    time: "2 分钟前",
    unread: true,
  },
  {
    id: "n-2",
    title: "新设备登录",
    description: "iPhone 16 Pro 已加入你的设备列表。",
    time: "1 小时前",
    unread: true,
  },
];
