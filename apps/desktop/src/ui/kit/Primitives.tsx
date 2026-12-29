import type { HTMLAttributes, ReactNode } from "react";

export function UtilityCard({
  dark = false,
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement> & { dark?: boolean; children?: ReactNode }) {
  return (
    <div className={`${dark ? "lp-card-dark" : "lp-card"} ${className}`.trim()} {...rest}>
      {children}
    </div>
  );
}

export type BadgeVariant =
  | "default"
  | "primary"
  | "secondary"
  | "info"
  | "dark"
  | "outline"
  | "warning"
  | "danger"
  | "success"
  | "destructive";

export function Badge({
  variant = "default",
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLSpanElement> & { variant?: BadgeVariant; children?: ReactNode }) {
  const mapped =
    variant === "secondary"
      ? "default"
      : variant === "success"
        ? "primary"
        : variant === "destructive"
          ? "danger"
          : variant;
  return (
    <span
      data-badge="true"
      className={`lp-badge lp-badge-${mapped} ${className}`.trim()}
      {...rest}
    >
      {children}
    </span>
  );
}

export function StatusPill({
  online,
  label,
  className = "",
}: {
  online: boolean;
  label?: string;
  className?: string;
}) {
  return (
    <span
      className={`lp-status-pill ${online ? "lp-status-pill-on" : "lp-status-pill-off"} ${className}`.trim()}
    >
      {online && <i className="lp-status-pill-on-dot" aria-hidden="true" />}
      {label ?? (online ? "在线" : "离线")}
    </span>
  );
}

export function Kbd({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <kbd className={`lp-kbd ${className}`.trim()}>{children}</kbd>;
}

export function HardwareDisplayStage({
  online = true,
  screenContent,
  actions,
  footerNote,
  className = "",
}: {
  online?: boolean;
  screenContent: ReactNode;
  actions?: ReactNode;
  footerNote?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`${online ? "lp-device-stage" : "lp-device-stage-light"} ${className}`.trim()}
    >
      <div className="flex flex-col items-center w-full">
        <div
          className={`lp-hardware-display ${online ? "" : "lp-hardware-display-off"}`.trim()}
        >
          <div
            className={`lp-hardware-screen ${online ? "" : "lp-hardware-screen-off"}`.trim()}
          >
            {screenContent}
          </div>
        </div>
        <div className={`lp-hardware-stand ${online ? "" : "lp-hardware-stand-off"}`.trim()} />
        <div className={`lp-hardware-base ${online ? "" : "lp-hardware-base-off"}`.trim()} />
      </div>
      {actions && <div className="flex items-center justify-center gap-3 flex-wrap">{actions}</div>}
      {footerNote}
    </div>
  );
}

export function DataTableRegion({
  label,
  className = "",
  children,
}: {
  label: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div
      role="region"
      aria-label={label}
      tabIndex={0}
      className={`lp-table-region ${className}`.trim()}
    >
      {children}
    </div>
  );
}
