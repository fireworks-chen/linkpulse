import type { DeviceOs } from "../types";

export function BrandMark() {
  return (
    <div className="flex items-center gap-1.5">
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <rect width="20" height="20" rx="5" fill="#0066CC" />
        <path
          d="M5.5 10H8L9.5 6.5L11.5 13.5L13 10H14.5"
          stroke="#FFFFFF"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <span className="font-title text-title-sm text-on-surface">瞬连</span>
    </div>
  );
}

export function DeviceOsIcon({
  os,
  active,
  offline,
  inheritColor = false,
  className = "w-3.5 h-3.5",
}: {
  os: DeviceOs;
  active: boolean;
  offline: boolean;
  inheritColor?: boolean;
  className?: string;
}) {
  const colorClass = inheritColor
    ? ""
    : offline
      ? "text-on-surface-variant"
      : active && os === "windows"
        ? "text-primary"
        : "text-on-surface-variant";

  if (os === "macos" || os === "ios") {
    return (
      <svg
        className={`${className} shrink-0 ${colorClass}`.trim()}
        viewBox="0 0 16 16"
        fill="currentColor"
        aria-hidden="true"
      >
        <path d="M11.6 8.3c0-1.6 1.3-2.4 1.4-2.5-.8-1.1-2-1.3-2.4-1.3-1-.1-2 .6-2.5.6-.5 0-1.3-.6-2.2-.6-1.1 0-2.1.7-2.7 1.7-1.2 2-.3 5 .8 6.6.6.8 1.2 1.7 2.1 1.7.8 0 1.2-.5 2.2-.5 1 0 1.3.5 2.2.5.9 0 1.5-.8 2.1-1.6.7-1 .9-1.9.9-2-.1 0-1.9-.7-1.9-2.6zM9.9 3.4c.5-.6.8-1.4.7-2.2-.7 0-1.5.5-2 1-.4.5-.8 1.3-.7 2.1.8.1 1.5-.4 2-.9z" />
      </svg>
    );
  }

  return (
    <svg
      className={`${className} shrink-0 ${colorClass}`.trim()}
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
    >
      <path d="M1 2.5L7.5 1.6V7.5H1V2.5ZM8.5 1.5L15 0.5V7.5H8.5V1.5ZM1 8.5H7.5V14.4L1 13.5V8.5ZM8.5 8.5H15V15.5L8.5 14.5V8.5Z" />
    </svg>
  );
}
