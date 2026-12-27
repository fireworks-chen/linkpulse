import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { AlertProvider, OverlayProvider, ToastProvider, TooltipProvider } from "@pikoloo/darwin-ui";
import { AppShell } from "./ui/AppShell";
import {
  DEFAULT_SHORTCUTS,
  INITIAL_PORT_RULES,
  INITIAL_FAVORITES,
  INITIAL_MOCK_DEVICES,
  INITIAL_RECENT_ASSIST_IDS,
} from "./ui/mockData";
import { AllDevicesPage, DeviceDetailPage, FavoritesPage } from "./ui/pages/DevicePages";
import { ConnectionOverlays, StartAssistPage } from "./ui/pages/AssistConnectPages";
import type {
  AppNavActions,
  ConnectionOverlayState,
  MockDevice,
  MockFavorite,
  MockPortRule,
  Preferences,
  ThemeMode,
  UiRoute,
} from "./ui/types";

const sessionTools = () => import("./ui/pages/SessionToolsPages");
const RemoteSessionPage = lazy(() => sessionTools().then((m) => ({ default: m.RemoteSessionPage })));
const TerminalPage = lazy(() => sessionTools().then((m) => ({ default: m.TerminalPage })));
const PortForwardingPage = lazy(() => sessionTools().then((m) => ({ default: m.PortForwardingPage })));
const MobilePreviewPage = lazy(() => import("./ui/pages/MobilePreviewPage"));
const FileTransferPage = lazy(() => import("./ui/pages/FileTransferPage"));
const SettingsPage = lazy(() =>
  import("./ui/pages/SettingsAuthMobilePages").then((m) => ({ default: m.SettingsPage })),
);
const LoginAccountPage = lazy(() =>
  import("./ui/pages/SettingsAuthMobilePages").then((m) => ({ default: m.LoginAccountPage })),
);

function initialRouteFromUrl(): UiRoute {
  if (typeof window === "undefined") return { kind: "device", deviceId: "mac-mini" };
  const params = new URLSearchParams(window.location.search);
  const page = params.get("page");
  switch (page) {
    case "offline":
      return { kind: "device", deviceId: "home-pc" };
    case "all-devices":
      return { kind: "all-devices" };
    case "assist":
      return { kind: "start-assist" };
    case "favorites":
      return { kind: "favorites" };
    case "settings":
      return { kind: "settings", tab: "general" };
    case "session":
      return { kind: "session", deviceId: "mac-mini" };
    case "port-forwarding":
      return { kind: "port-forwarding", deviceId: "mac-mini" };
    case "file-transfer":
      return { kind: "file-transfer", deviceId: "mac-mini" };
    case "mobile":
      return { kind: "mobile-preview" };
    case "login":
      return { kind: "login" };
    default:
      return { kind: "device", deviceId: "mac-mini" };
  }
}

function initialThemeFromUrl(): ThemeMode {
  if (typeof window === "undefined") return "light";
  const t = new URLSearchParams(window.location.search).get("theme");
  return t === "dark" ? "dark" : "light";
}

function AppContent() {
  const [route, setRoute] = useState<UiRoute>(initialRouteFromUrl);
  const [theme, setTheme] = useState<ThemeMode>(initialThemeFromUrl);
  const [devices, setDevices] = useState<MockDevice[]>(INITIAL_MOCK_DEVICES);
  const [account, setAccount] = useState("");
  const [incoming, setIncoming] = useState<AppNavActions["incoming"]>("pending");
  const [rules, setRules] = useState<Record<string, MockPortRule[]>>({ "mac-mini": INITIAL_PORT_RULES });
  const [peer, setPeer] = useState<MockDevice>();
  const [prefs, setPrefs] = useState<Preferences>({
    allowRemote: true,
    allowAssist: true,
    allowAccount: true,
    allowFiles: true,
    verification: "临时验证码",
    code: "K7M9P2",
    customCode: "",
    autoStart: true,
    awake: true,
    update: true,
    wake: true,
    dragFile: true,
    detect: false,
    receivePath: "~/Downloads/LinkPulse",
    closeAction: "后台运行",
    proxy: "不使用代理",
    host: "127.0.0.1",
    port: "7890",
    server: "signal.linkpulse.local:443",
    shortcuts: DEFAULT_SHORTCUTS,
    localKeys: [],
    winKey: "Command",
    altKey: "Option",
    lock: "",
  });
  const [favorites, setFavorites] = useState<MockFavorite[]>(INITIAL_FAVORITES);
  const [recentAssistIds, setRecentAssistIds] = useState<string[]>(INITIAL_RECENT_ASSIST_IDS);
  const [overlay, setOverlay] = useState<ConnectionOverlayState>(null);

  useEffect(() => {
    if (overlay?.kind === "connecting") void sessionTools();
  }, [overlay]);

  // Keep Darwin UI's light/dark CSS variables and Tailwind .dark class in sync
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
      root.setAttribute("data-theme", "dark");
    } else {
      root.classList.remove("dark");
      root.setAttribute("data-theme", "light");
    }
  }, [theme]);

  const nav = useMemo<AppNavActions>(() => {
    const target = (code: string): MockDevice => {
      const known = devices.find((d) => d.deviceCode === code);
      if (known) return known;
      const fav = [...favorites, ...INITIAL_FAVORITES].find((f) => f.deviceCode === code);
      return {
        id: code,
        deviceCode: code,
        os: fav?.os ?? "windows",
        category: "computer",
        name: fav?.note || "伙伴设备 " + code,
        online: fav?.online ?? true,
        ip: "",
        resolution: "1920 × 1080 · 60Hz",
        lastSeen: "",
        systemVersion: fav?.os === "macos" ? "macOS" : "Windows",
      };
    };
    return {
      target,
      prefs,
      account,
      setAccount,
      incoming,
      setIncoming,
      rules,
      setRules: (id, list) => setRules((prev) => ({ ...prev, [id]: list })),
      configure: (patch) => {
        setPrefs((prev) => ({ ...prev, ...patch }));
        if (patch.allowRemote === false || patch.allowAccount === false) setIncoming(null);
      },
      updateDevice: (id, patch) => {
        setDevices((list) => list.map((d) => (d.id === id ? { ...d, ...patch } : d)));
        setPeer((d) => (d?.id === id ? { ...d, ...patch } : d));
      },
      assist: (code, wait) => {
        const device = target(code);
        setOverlay({
          kind: !device.online ? "failed" : wait ? "waiting-approval" : "enter-code",
          device,
        });
      },
      connected: (device, viewOnly) => {
        setPeer(device);
        if (route.kind === "start-assist" || route.kind === "favorites")
          setRecentAssistIds((ids) =>
            [device.deviceCode, ...ids.filter((id) => id !== device.deviceCode)].slice(0, 8),
          );
        setOverlay(null);
        setRoute({ kind: "session", deviceId: device.id, viewOnly, source: route });
      },
      route,
      navigate: (next) => setRoute(next),
      devices,
      favorites,
      recentAssistIds,
      theme,
      setTheme,
      overlay,
      openOverlay: (next) => setOverlay(next),
      closeOverlay: () => setOverlay(null),
      startConnectDevice: (device, opts) => {
        setOverlay({
          kind: device.online ? "connecting" : "failed",
          device,
          viewOnly: opts?.viewOnly,
        });
      },
      addFavorite: (fav) => setFavorites((prev) => [{ ...fav, id: `fav-${Date.now()}` }, ...prev]),
      removeFavorite: (id) => setFavorites((prev) => prev.filter((item) => item.id !== id)),
      clearRecentAssist: () => setRecentAssistIds([]),
      removeRecentAssist: (code) => setRecentAssistIds((prev) => prev.filter((item) => item !== code)),
    };
  }, [route, devices, favorites, recentAssistIds, theme, overlay, prefs, account, incoming, rules]);

  // Fullscreen remote session takes over the window directly
  if (route.kind === "session") {
    const target = devices.find((d) => d.id === route.deviceId) ?? peer ?? devices[0];
    return (
      <div className="h-screen w-screen overflow-hidden bg-background text-foreground">
        <Suspense
          fallback={
            <div className="empty" role="status">
              正在连接…
            </div>
          }
        >
          <RemoteSessionPage device={target} viewOnly={route.viewOnly} nav={nav} />
        </Suspense>
        <ConnectionOverlays nav={nav} />
      </div>
    );
  }

  const routeKey = route.kind === "device" ? `device-${route.deviceId}` : route.kind;

  const renderPage = () => {
    switch (route.kind) {
      case "device": {
        const target = devices.find((d) => d.id === route.deviceId) ?? devices[0];
        return <DeviceDetailPage device={target} nav={nav} />;
      }
      case "all-devices":
        return <AllDevicesPage nav={nav} />;
      case "start-assist":
        return <StartAssistPage nav={nav} />;
      case "favorites":
        return <FavoritesPage nav={nav} />;
      case "settings":
        return <SettingsPage nav={nav} initialTab={route.tab} />;
      case "terminal":
      case "port-forwarding":
      case "file-transfer": {
        const target = devices.find((d) => d.id === route.deviceId) ?? peer ?? devices[0];
        if (route.kind === "terminal") return <TerminalPage device={target} nav={nav} />;
        if (route.kind === "port-forwarding") return <PortForwardingPage device={target} nav={nav} />;
        return <FileTransferPage device={target} nav={nav} />;
      }
      case "mobile-preview":
        return <MobilePreviewPage nav={nav} />;
      case "login":
        return <LoginAccountPage nav={nav} />;
    }
  };

  return (
    <div className="h-screen w-screen overflow-hidden">
      <AppShell nav={nav}>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div
            key={routeKey}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.16, ease: [0.32, 0.72, 0, 1] }}
            className="h-full w-full overflow-y-auto"
          >
            <Suspense
              fallback={
                <div className="empty" role="status">
                  正在载入…
                </div>
              }
            >
              {renderPage()}
            </Suspense>
          </motion.div>
        </AnimatePresence>
      </AppShell>
      <ConnectionOverlays nav={nav} />
    </div>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <OverlayProvider>
        <TooltipProvider>
          <AlertProvider>
            <ToastProvider>
              <AppContent />
            </ToastProvider>
          </AlertProvider>
        </TooltipProvider>
      </OverlayProvider>
    </MotionConfig>
  );
}
