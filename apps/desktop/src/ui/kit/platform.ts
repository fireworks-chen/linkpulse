export type DesktopPlatform = "macos" | "windows" | "other";

export function detectDesktopPlatform(): DesktopPlatform {
  if (typeof navigator === "undefined") return "other";
  const ua = `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`;
  if (/Mac|iPhone|iPad|iPod/i.test(ua)) return "macos";
  if (/Win/i.test(ua)) return "windows";
  return "other";
}

export function isMacPlatform(): boolean {
  return detectDesktopPlatform() === "macos";
}

export function isWindowsPlatform(): boolean {
  return detectDesktopPlatform() === "windows";
}

/**
 * Stamps `data-platform="macos" | "windows" | "other"` onto `<html>` so CSS tokens
 * adapt typography, tracking, and window chrome cleanly per operating system.
 */
export function syncDocumentPlatform(): DesktopPlatform {
  const platform = detectDesktopPlatform();
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.dataset.platform = platform;
  }
  return platform;
}
