import { isTauriRuntime } from "../lib/tauriBridge";

export function TrafficLights() {
  // Inside native macOS Tauri Overlay titleBarStyle, the OS renders real traffic lights.
  const isNativeMac =
    isTauriRuntime() && typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent);
  // Inside native Windows Tauri, Windows renders standard min/max/close buttons in the native title bar.
  const isNativeWin =
    isTauriRuntime() && typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);

  if (isNativeMac) {
    return <div className="w-[54px] h-3 shrink-0" aria-hidden="true" />;
  }

  if (isNativeWin) {
    return null;
  }

  return (
    <div className="flex items-center gap-2" aria-hidden="true">
      <span className="traffic-dot traffic-red" />
      <span className="traffic-dot traffic-yellow" />
      <span className="traffic-dot traffic-green" />
    </div>
  );
}
