import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@pikoloo/darwin-ui/styles.css";
import "./base.css";
import "./index.css";
import { App, type StandaloneToolWindowKind, type StandaloneToolWindowTarget } from "./App";
import { SendFloat } from "./ui/SendFloat";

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
  const toolWindow = parseStandaloneToolWindow(search);
  if (toolWindow) {
    return <App standaloneTool={toolWindow} />;
  }
  return <App />;
}

const rootElement = typeof document !== "undefined" ? document.getElementById("root") : null;
if (rootElement) {
  createRoot(rootElement).render(
    <StrictMode>
      <RootEntry />
    </StrictMode>
  );
}
