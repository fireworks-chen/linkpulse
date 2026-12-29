import {
  isValidElement,
  type ReactElement,
  type ReactNode,
} from "react";
import { Menu as BaseMenu } from "@base-ui/react/menu";
import { Popover as BasePopover } from "@base-ui/react/popover";
import { Tooltip as BaseTooltip } from "@base-ui/react/tooltip";
import { ChevronRight } from "lucide-react";

type Align = "start" | "center" | "end";
type Side = "top" | "bottom" | "left" | "right";

function extractRenderElement(children: ReactNode, asChild?: boolean): ReactElement | undefined {
  if (asChild && isValidElement(children)) {
    return children;
  }
  return undefined;
}

/* ============================================================================
 * Popover (@base-ui/react/popover)
 * ============================================================================ */

export function Popover({
  open,
  onOpenChange,
  children,
}: {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
}) {
  return (
    <BasePopover.Root open={open} onOpenChange={(next) => onOpenChange?.(next)}>
      {children}
    </BasePopover.Root>
  );
}

export function PopoverTrigger({
  children,
  asChild,
  className,
}: {
  children: ReactNode;
  asChild?: boolean;
  className?: string;
}) {
  const renderEl = extractRenderElement(children, asChild);
  if (renderEl) {
    return <BasePopover.Trigger render={renderEl} className={className} />;
  }
  return (
    <BasePopover.Trigger className={className}>
      {children}
    </BasePopover.Trigger>
  );
}

export function PopoverContent({
  children,
  className = "",
  align = "center",
  side = "bottom",
  sideOffset = 8,
  glass: _glass,
}: {
  children: ReactNode;
  className?: string;
  align?: Align;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  if (typeof document === "undefined") {
    return null;
  }
  return (
    <BasePopover.Portal>
      <BasePopover.Positioner
        side={side}
        align={align}
        sideOffset={sideOffset}
        collisionPadding={10}
        className="lp-positioner"
      >
        <BasePopover.Popup className={`lp-popover-popup ${className}`.trim()}>
          {children}
        </BasePopover.Popup>
      </BasePopover.Positioner>
    </BasePopover.Portal>
  );
}

/* ============================================================================
 * DropdownMenu (@base-ui/react/menu — with cascading Submenu support)
 * ============================================================================ */

export function DropdownMenu({
  open,
  onOpenChange,
  children,
}: {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
}) {
  return (
    <BaseMenu.Root open={open} onOpenChange={(next) => onOpenChange?.(next)}>
      {children}
    </BaseMenu.Root>
  );
}

export function DropdownMenuTrigger({
  children,
  asChild,
  className,
}: {
  children: ReactNode;
  asChild?: boolean;
  className?: string;
}) {
  const renderEl = extractRenderElement(children, asChild);
  if (renderEl) {
    return <BaseMenu.Trigger render={renderEl} className={className} />;
  }
  return <BaseMenu.Trigger className={className}>{children}</BaseMenu.Trigger>;
}

export function DropdownMenuContent({
  children,
  className = "",
  align = "start",
  side = "bottom",
  sideOffset = 6,
  glass: _glass,
}: {
  children: ReactNode;
  className?: string;
  align?: Align;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  if (typeof document === "undefined") {
    return null;
  }
  return (
    <BaseMenu.Portal>
      <BaseMenu.Positioner
        side={side}
        align={align}
        sideOffset={sideOffset}
        collisionPadding={10}
        className="lp-positioner"
      >
        <BaseMenu.Popup className={`lp-menu-popup ${className}`.trim()}>
          {children}
        </BaseMenu.Popup>
      </BaseMenu.Positioner>
    </BaseMenu.Portal>
  );
}

export function DropdownMenuItem({
  children,
  onSelect,
  onClick,
  disabled,
  destructive = false,
  className = "",
}: {
  children: ReactNode;
  onSelect?: () => void;
  onClick?: () => void;
  disabled?: boolean;
  destructive?: boolean;
  className?: string;
}) {
  return (
    <BaseMenu.Item
      disabled={disabled}
      onClick={() => {
        if (disabled) return;
        onSelect?.();
        onClick?.();
      }}
      className={`lp-menu-item ${destructive ? "lp-menu-item-danger" : ""} ${className}`.trim()}
    >
      <span className="inline-flex items-center gap-2.5 min-w-0 flex-1">{children}</span>
    </BaseMenu.Item>
  );
}

export function DropdownMenuLabel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <div className={`lp-menu-label ${className}`.trim()}>{children}</div>;
}

export function DropdownMenuSeparator({ className = "" }: { className?: string }) {
  return <BaseMenu.Separator className={`lp-menu-sep ${className}`.trim()} />;
}

export function DropdownMenuSub({ children }: { children: ReactNode }) {
  return <BaseMenu.SubmenuRoot>{children}</BaseMenu.SubmenuRoot>;
}

export function DropdownMenuSubTrigger({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <BaseMenu.SubmenuTrigger className={`lp-menu-item ${className}`.trim()}>
      <span className="inline-flex items-center gap-2.5 min-w-0 flex-1">{children}</span>
      <ChevronRight size={14} className="text-[var(--lp-ink-48)] shrink-0" />
    </BaseMenu.SubmenuTrigger>
  );
}

export function DropdownMenuSubContent({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  if (typeof document === "undefined") return null;
  return (
    <BaseMenu.Portal>
      <BaseMenu.Positioner side="right" align="start" sideOffset={6} collisionPadding={10} className="lp-positioner">
        <BaseMenu.Popup className={`lp-menu-popup ${className}`.trim()}>
          {children}
        </BaseMenu.Popup>
      </BaseMenu.Positioner>
    </BaseMenu.Portal>
  );
}

/* ============================================================================
 * Tooltip (@base-ui/react/tooltip)
 * ============================================================================ */

export function TooltipProvider({
  delay = 280,
  children,
}: {
  delay?: number;
  children: ReactNode;
}) {
  return <BaseTooltip.Provider delay={delay}>{children}</BaseTooltip.Provider>;
}

export function Tooltip({ children }: { children: ReactNode }) {
  return <BaseTooltip.Root>{children}</BaseTooltip.Root>;
}

export function TooltipTrigger({
  children,
  asChild,
  className,
}: {
  children: ReactNode;
  asChild?: boolean;
  className?: string;
}) {
  const renderEl = extractRenderElement(children, asChild);
  if (renderEl) {
    return <BaseTooltip.Trigger render={renderEl} className={className} />;
  }
  return <BaseTooltip.Trigger className={className}>{children}</BaseTooltip.Trigger>;
}

export function TooltipContent({
  children,
  className = "",
  side = "top",
  sideOffset = 6,
  glass: _glass,
}: {
  children: ReactNode;
  className?: string;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  if (typeof document === "undefined") return null;
  return (
    <BaseTooltip.Portal>
      <BaseTooltip.Positioner side={side} sideOffset={sideOffset} collisionPadding={10} className="lp-positioner">
        <BaseTooltip.Popup className={`lp-tooltip-popup ${className}`.trim()}>
          {children}
        </BaseTooltip.Popup>
      </BaseTooltip.Positioner>
    </BaseTooltip.Portal>
  );
}
