import alpine from "../assets/alpenglow.jpg";
import bloom from "../assets/win11_bloom_wallpaper.jpg";
import { isTauriRuntime } from "../lib/tauriBridge";
import type { MockOs } from "./types";

/**
 * Clean decorative OS wallpaper thumbnail for device cards and browser/mobile previews.
 * Architecture guard: In Tauri desktop runtime (`isTauriRuntime()`), interactive WebView
 * remote-session rendering is strictly disabled because real video sessions run exclusively
 * in native Metal / D3D11 GPU windows.
 */
export function DesktopScene({
  os,
  interactive = false,
  session: _session = false,
  display = 1,
}: {
  os: MockOs;
  interactive?: boolean;
  session?: boolean;
  display?: number;
}) {
  const mac = os === "macos";
  const allowInteractive = interactive && !isTauriRuntime();

  return (
    <div
      className={`scene ${mac ? "alpine" : "bloom"} ${display === 2 ? "second" : ""}`}
      style={{ backgroundImage: `url("${mac ? alpine : bloom}")` }}
      aria-hidden={!allowInteractive}
      inert={!allowInteractive}
    >
      <div className="scene-veil" />
    </div>
  );
}
