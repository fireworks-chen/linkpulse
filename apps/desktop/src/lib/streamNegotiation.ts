import {
  QUALITY_META,
  SESSION_PERMISSION_CONTROL_ONLY,
  SESSION_PERMISSION_VIEW_ONLY,
  type DeviceInfo,
  type HostCapabilities,
  type QualityPreset,
  type SessionPermission,
  type SessionRequest,
} from "../types";

export interface LocalDisplayMetrics {
  logicalWidth: number;
  logicalHeight: number;
  devicePixelRatio: number;
}

export interface NegotiatedStreamConfig {
  width: number;
  height: number;
  fps: number;
  localPhysicalWidth: number;
  localPhysicalHeight: number;
}

const VIRTUAL_DISPLAY_STORAGE_KEY = "linkpulse.prefer_virtual_display";

const QUALITY_BOUNDS: Record<
  QualityPreset,
  { maxLongEdge: number; maxShortEdge: number; fps: number }
> = {
  smooth: { maxLongEdge: 1920, maxShortEdge: 1080, fps: 60 },
  balanced: { maxLongEdge: 2560, maxShortEdge: 1440, fps: 60 },
  original: { maxLongEdge: 3840, maxShortEdge: 2160, fps: 120 },
};

const MIN_STREAM_WIDTH = 640;
const MIN_STREAM_HEIGHT = 360;

function alignEven(value: number, minVal: number, maxVal: number): number {
  const safeMax = Math.max(minVal, Math.floor(maxVal / 2) * 2);
  const rounded = Math.round(value / 2) * 2;
  return Math.min(safeMax, Math.max(minVal, rounded));
}

function parseResolutionBounds(raw: string | undefined | null): [number, number] | null {
  if (!raw) return null;
  const match = raw.match(/(\d{3,5})\s*[x×]\s*(\d{3,5})/i);
  if (!match) return null;
  const width = Number(match[1]);
  const height = Number(match[2]);
  if (
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width < MIN_STREAM_WIDTH ||
    height < MIN_STREAM_HEIGHT
  ) {
    return null;
  }
  return [width, height];
}

export function readLocalDisplayMetrics(): LocalDisplayMetrics {
  if (typeof window === "undefined") {
    return { logicalWidth: 1920, logicalHeight: 1080, devicePixelRatio: 1 };
  }

  const rawWidth = Number(window.screen?.width);
  const rawHeight = Number(window.screen?.height);
  const rawDpr = Number(window.devicePixelRatio);

  const dpr = Number.isFinite(rawDpr) && rawDpr > 0 && rawDpr <= 6 ? rawDpr : 1;
  const logicalWidth =
    Number.isFinite(rawWidth) && rawWidth >= 320 ? rawWidth : 1920;
  const logicalHeight =
    Number.isFinite(rawHeight) && rawHeight >= 240 ? rawHeight : 1080;

  return {
    logicalWidth,
    logicalHeight,
    devicePixelRatio: dpr,
  };
}

/**
 * Negotiates client stream dimensions and frame rate based on:
 * - Local display physical resolution & aspect ratio (preserving native aspect ratio without upscaling)
 * - Selected quality preset caps (smooth <= 1080p, balanced <= 1440p, original <= 4K), even-aligned
 * - Target device capabilities.max_fps (capped via Math.min(profile.fps, targetMaxFps))
 */
export function negotiateStreamConfig(
  quality: QualityPreset,
  targetDevice?: DeviceInfo | null,
  display: LocalDisplayMetrics = readLocalDisplayMetrics()
): NegotiatedStreamConfig {
  const bounds = QUALITY_BOUNDS[quality];
  const profile = QUALITY_META[quality];

  let physW = Math.round(display.logicalWidth * display.devicePixelRatio);
  let physH = Math.round(display.logicalHeight * display.devicePixelRatio);

  if (!Number.isFinite(physW) || !Number.isFinite(physH) || physW < 640 || physH < 360) {
    physW = 1920;
    physH = 1080;
  }

  const isPortrait = physH > physW;
  let capW = isPortrait ? bounds.maxShortEdge : bounds.maxLongEdge;
  let capH = isPortrait ? bounds.maxLongEdge : bounds.maxShortEdge;

  // Clamp requested dimensions against the target host's advertised max resolution.
  const liveHostCaps = targetDevice?.host_capabilities;
  const targetResBounds: [number, number] | null =
    liveHostCaps &&
    Number.isFinite(liveHostCaps.max_width) &&
    Number.isFinite(liveHostCaps.max_height) &&
    liveHostCaps.max_width >= MIN_STREAM_WIDTH &&
    liveHostCaps.max_height >= MIN_STREAM_HEIGHT
      ? [liveHostCaps.max_width, liveHostCaps.max_height]
      : parseResolutionBounds(targetDevice?.capabilities?.max_resolution);

  if (targetResBounds) {
    capW = Math.min(capW, targetResBounds[0]);
    capH = Math.min(capH, targetResBounds[1]);
  }

  // Preserve exact local aspect ratio and avoid upscaling beyond the local display.
  const scale = Math.min(1, capW / physW, capH / physH);
  const minW = isPortrait ? MIN_STREAM_HEIGHT : MIN_STREAM_WIDTH;
  const minH = isPortrait ? MIN_STREAM_WIDTH : MIN_STREAM_HEIGHT;

  const width = alignEven(physW * scale, minW, capW);
  const height = alignEven(physH * scale, minH, capH);

  const rawTargetFps =
    (liveHostCaps && liveHostCaps.max_fps > 0 ? liveHostCaps.max_fps : null) ??
    targetDevice?.capabilities?.max_fps;
  const targetMaxFps =
    typeof rawTargetFps === "number" && Number.isFinite(rawTargetFps) && rawTargetFps > 0
      ? Math.max(30, Math.min(240, Math.round(rawTargetFps)))
      : profile.fps;

  const fps = Math.min(profile.fps, targetMaxFps);

  return {
    width,
    height,
    fps,
    localPhysicalWidth: alignEven(physW, minW, 7680),
    localPhysicalHeight: alignEven(physH, minH, 7680),
  };
}

export function deviceSupportsVirtualDisplay(
  device?: DeviceInfo | null,
  hostCapabilities?: HostCapabilities | null
): boolean {
  if (hostCapabilities) {
    return (
      hostCapabilities.virtual_display === "ready" ||
      hostCapabilities.virtual_display === "experimental_opt_in"
    );
  }
  return Boolean(device && device.os === "windows" && device.capabilities?.virtual_display);
}

export interface BuildSessionRequestOptions {
  quality: QualityPreset;
  viewOnly?: boolean;
  virtualDisplay?: boolean;
  hostCapabilities?: HostCapabilities | null;
  display?: LocalDisplayMetrics;
  requestedPermissions?: SessionPermission | null;
}

/**
 * Builds a least-privilege `SessionRequest` with even-aligned display negotiation
 * and capability-clamped virtual display preference.
 */
export function buildSessionRequest(
  targetDevice: DeviceInfo,
  options: BuildSessionRequestOptions
): SessionRequest {
  const viewOnly = Boolean(options.viewOnly);
  const negotiated = negotiateStreamConfig(options.quality, targetDevice, options.display);
  const canUseVirtualDisplay = deviceSupportsVirtualDisplay(
    targetDevice,
    options.hostCapabilities
  );
  const defaultPermissions: SessionPermission = viewOnly
    ? {
        ...SESSION_PERMISSION_VIEW_ONLY,
        tools: { ...SESSION_PERMISSION_VIEW_ONLY.tools },
      }
    : {
        ...SESSION_PERMISSION_CONTROL_ONLY,
        tools: { ...SESSION_PERMISSION_CONTROL_ONLY.tools },
      };

  const requestedPermissions = options.requestedPermissions
    ? {
        view: options.requestedPermissions.view,
        input: viewOnly ? false : options.requestedPermissions.input,
        tools: { ...options.requestedPermissions.tools },
      }
    : defaultPermissions;

  return {
    target_device_id: targetDevice.device_id,
    quality: options.quality,
    view_only: viewOnly,
    virtual_display: Boolean(options.virtualDisplay) && canUseVirtualDisplay,
    client_width: negotiated.width,
    client_height: negotiated.height,
    client_fps: negotiated.fps,
    requested_permissions: requestedPermissions,
  };
}

export function loadVirtualDisplayPreference(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.localStorage.getItem(VIRTUAL_DISPLAY_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function saveVirtualDisplayPreference(enabled: boolean): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(VIRTUAL_DISPLAY_STORAGE_KEY, enabled ? "true" : "false");
  } catch {
    // Ignore storage quota / privacy mode errors cleanly.
  }
}

function legacyCopyText(text: string): boolean {
  if (typeof document === "undefined") return false;
  const previousFocus = document.activeElement as HTMLElement | null;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.cssText =
    "position:fixed;inset-block-start:0;inset-inline-start:0;width:1px;height:1px;opacity:0;pointer-events:none";
  document.body.append(textarea);
  textarea.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    textarea.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  const clean = text.trim();
  if (!clean) return false;
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(clean);
      return true;
    }
  } catch {
    // Fall back to synchronous execCommand copy below.
  }
  return legacyCopyText(clean);
}
