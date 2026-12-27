import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@pikoloo/darwin-ui/styles.css";
import "./base.css";
import "./index.css";
import { App } from "./App";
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

export function RootEntry({ search }: { search?: string } = {}) {
  if (isSendFloatWindow(search)) {
    return <SendFloat />;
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
