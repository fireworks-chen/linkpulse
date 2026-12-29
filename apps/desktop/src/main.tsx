import { StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import "./base.css";
import "./index.css";
import { App, type StandaloneToolWindowKind, type StandaloneToolWindowTarget } from "./App";
import { HostControlledBar } from "./ui/HostControlledBar";
import { SendFloat } from "./ui/SendFloat";
import { syncDocumentPlatform } from "./ui/kit";

type RootHostElement = HTMLElement & { __lpReactRoot?: Root };

/**
 * Returns true when the WebView window was opened as the dedicated host send-float overlay
 * (`index.html?window=send-float`, matching `apps/desktop/src-tauri/src/send_float.rs`).
 */
export function isSendFloatWindow(
  search: string = typeof window !== "undefined" ? window.location.search : ""
): boolean {
  return new URLSearchParams(search).get("window") === "send-float";
}

/**
 * Returns true when the WebView window was opened as the dedicated host-controlled floating
 * status bar (`index.html?window=host-controlled`, matching `host_controlled.rs`).
 */
export function isHostControlledWindow(
  search: string = typeof window !== "undefined" ? window.location.search : ""
): boolean {
  return new URLSearchParams(search).get("window") === "host-controlled";
}

/**
 * Parses standalone child tool window query parameters (`?window=file-transfer|terminal|port-forwarding&device=<id>`).
 */
export function parseStandaloneToolWindow(
  search: string = typeof window !== "undefined" ? window.location.search : ""
): StandaloneToolWindowTarget | null {
  const params = new URLSearchParams(search);
  const win = params.get("window");
  if (win !== "file-transfer" && win !== "terminal" && win !== "port-forwarding") {
    return null;
  }
  return {
    kind: win as StandaloneToolWindowKind,
    deviceId: (params.get("device") ?? "").trim(),
  };
}

export function RootEntry({ search }: { search?: string } = {}) {
  if (isSendFloatWindow(search)) {
    return <SendFloat />;
  }
  if (isHostControlledWindow(search)) {
    return <HostControlledBar search={search} />;
  }
  const toolWindow = parseStandaloneToolWindow(search);
  if (toolWindow) {
    return <App standaloneTool={toolWindow} />;
  }
  return <App />;
}

if (typeof document !== "undefined") {
  syncDocumentPlatform();
  if (isSendFloatWindow() || isHostControlledWindow()) {
    document.body.dataset.windowTransparent = "true";
  }
  const rootElement = document.getElementById("root") as RootHostElement | null;
  if (rootElement) {
    // Prevent Vite HMR invalidation of main.tsx from mounting a second parallel React root
    // (which would leave stale Base UI dialog portals and duplicate store listeners alive).
    if (!rootElement.__lpReactRoot && rootElement.hasChildNodes()) {
      window.location.reload();
    } else {
      const root = rootElement.__lpReactRoot ?? createRoot(rootElement);
      rootElement.__lpReactRoot = root;
      root.render(
        <StrictMode>
          <RootEntry />
        </StrictMode>
      );
    }
  }
}
