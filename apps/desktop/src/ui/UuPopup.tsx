import {
  cloneElement,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
  type ReactElement,
  type ReactNode,
  type RefObject,
} from "react";
import { createPortal } from "react-dom";

type Align = "start" | "center" | "end";
type Side = "top" | "bottom" | "left" | "right";

interface PopupContextValue {
  open: boolean;
  setOpen: (next: boolean) => void;
  triggerRef: RefObject<HTMLElement | null>;
  contentRef: RefObject<HTMLDivElement | null>;
  role: "dialog" | "menu";
}

const PopupContext = createContext<PopupContextValue | null>(null);

function usePopupContext(name: string): PopupContextValue {
  const ctx = useContext(PopupContext);
  if (!ctx) {
    throw new Error(`${name} must be rendered inside its root provider`);
  }
  return ctx;
}

function assignRef<T>(ref: unknown, value: T | null) {
  if (!ref) return;
  if (typeof ref === "function") {
    ref(value);
  } else if (typeof ref === "object" && "current" in ref) {
    (ref as { current: T | null }).current = value;
  }
}

function computeClampedPosition(
  triggerRect: DOMRect,
  contentRect: DOMRect,
  side: Side,
  align: Align,
  sideOffset: number
): { top: number; left: number } {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1024;
  const vh = typeof window !== "undefined" ? window.innerHeight : 768;
  const pad = 8;

  let top = 0;
  let left = 0;

  if (side === "bottom" || side === "top") {
    top =
      side === "bottom"
        ? triggerRect.bottom + sideOffset
        : triggerRect.top - contentRect.height - sideOffset;

    if (side === "bottom" && top + contentRect.height > vh - pad) {
      const flipped = triggerRect.top - contentRect.height - sideOffset;
      if (flipped >= pad) top = flipped;
    } else if (side === "top" && top < pad) {
      const flipped = triggerRect.bottom + sideOffset;
      if (flipped + contentRect.height <= vh - pad) top = flipped;
    }

    if (align === "start") {
      left = triggerRect.left;
    } else if (align === "center") {
      left = triggerRect.left + triggerRect.width / 2 - contentRect.width / 2;
    } else {
      left = triggerRect.right - contentRect.width;
    }
  } else {
    left =
      side === "right"
        ? triggerRect.right + sideOffset
        : triggerRect.left - contentRect.width - sideOffset;

    if (side === "right" && left + contentRect.width > vw - pad) {
      const flipped = triggerRect.left - contentRect.width - sideOffset;
      if (flipped >= pad) left = flipped;
    } else if (side === "left" && left < pad) {
      const flipped = triggerRect.right + sideOffset;
      if (flipped + contentRect.width <= vw - pad) left = flipped;
    }

    if (align === "start") {
      top = triggerRect.top;
    } else if (align === "center") {
      top = triggerRect.top + triggerRect.height / 2 - contentRect.height / 2;
    } else {
      top = triggerRect.bottom - contentRect.height;
    }
  }

  const maxLeft = Math.max(pad, vw - contentRect.width - pad);
  const maxTop = Math.max(pad, vh - contentRect.height - pad);
  left = Math.min(Math.max(pad, left), maxLeft);
  top = Math.min(Math.max(pad, top), maxTop);

  return { top: Math.round(top), left: Math.round(left) };
}

function PopupRoot({
  children,
  open: controlledOpen,
  onOpenChange,
  role,
}: {
  children: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  role: "dialog" | "menu";
}) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(false);
  const triggerRef = useRef<HTMLElement | null>(null);
  const contentRef = useRef<HTMLDivElement | null>(null);

  const open = controlledOpen !== undefined ? controlledOpen : uncontrolledOpen;
  const setOpen = useCallback(
    (next: boolean) => {
      if (controlledOpen === undefined) {
        setUncontrolledOpen(next);
      }
      onOpenChange?.(next);
    },
    [controlledOpen, onOpenChange]
  );

  useEffect(() => {
    if (!open || typeof document === "undefined") return;

    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (triggerRef.current?.contains(target)) return;
      if (contentRef.current?.contains(target)) return;
      setOpen(false);
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("pointerdown", handlePointerDown, true);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown, true);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open, setOpen]);

  return (
    <PopupContext.Provider value={{ open, setOpen, triggerRef, contentRef, role }}>
      {children}
    </PopupContext.Provider>
  );
}

function PopupTrigger({
  children,
  asChild,
  className,
}: {
  children: ReactNode;
  asChild?: boolean;
  className?: string;
}) {
  const { open, setOpen, triggerRef, role } = usePopupContext("PopupTrigger");

  const handleToggle = (e: ReactMouseEvent) => {
    e.stopPropagation();
    setOpen(!open);
  };

  if (asChild && isValidElement(children)) {
    const child = children as ReactElement<{
      ref?: unknown;
      onClick?: (e: ReactMouseEvent) => void;
      "aria-expanded"?: boolean;
      "aria-haspopup"?: "menu" | "dialog" | boolean;
    }>;
    const origOnClick = child.props.onClick;
    const origRef = (child as unknown as { props: { ref?: unknown }; ref?: unknown }).props?.ref ??
      (child as unknown as { ref?: unknown }).ref;

    return cloneElement(child, {
      ref: (node: HTMLElement | null) => {
        triggerRef.current = node;
        assignRef(origRef, node);
      },
      onClick: (e: ReactMouseEvent) => {
        origOnClick?.(e);
        if (!e.defaultPrevented) {
          handleToggle(e);
        }
      },
      "aria-expanded": open,
      "aria-haspopup": role === "menu" ? "menu" : "dialog",
    });
  }

  return (
    <button
      ref={(node) => {
        triggerRef.current = node;
      }}
      type="button"
      className={className}
      aria-expanded={open}
      aria-haspopup={role === "menu" ? "menu" : "dialog"}
      onClick={handleToggle}
    >
      {children}
    </button>
  );
}

function PopupContent({
  children,
  className = "",
  align = "end",
  side = "bottom",
  sideOffset = 6,
  glass = false,
}: {
  children: ReactNode;
  className?: string;
  align?: Align;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  const { open, triggerRef, contentRef, role } = usePopupContext("PopupContent");
  const [coords, setCoords] = useState<{ top: number; left: number } | null>(null);

  const reposition = useCallback(() => {
    const triggerEl = triggerRef.current;
    const contentEl = contentRef.current;
    if (!triggerEl || !contentEl) return;

    const next = computeClampedPosition(
      triggerEl.getBoundingClientRect(),
      contentEl.getBoundingClientRect(),
      side,
      align,
      sideOffset
    );
    setCoords((prev) => {
      if (prev && Math.abs(prev.top - next.top) <= 0.5 && Math.abs(prev.left - next.left) <= 0.5) {
        return prev;
      }
      return next;
    });
  }, [align, side, sideOffset, triggerRef, contentRef]);

  useLayoutEffect(() => {
    if (!open) {
      setCoords(null);
      return;
    }
    reposition();
  }, [open, reposition]);

  useEffect(() => {
    if (!open || typeof window === "undefined") return;
    const handleUpdate = () => reposition();
    window.addEventListener("resize", handleUpdate);
    window.addEventListener("scroll", handleUpdate, true);
    return () => {
      window.removeEventListener("resize", handleUpdate);
      window.removeEventListener("scroll", handleUpdate, true);
    };
  }, [open, reposition]);

  if (!open || typeof document === "undefined") return null;

  const baseStyle: CSSProperties = {
    position: "fixed",
    zIndex: 9999,
    top: coords ? `${coords.top}px` : "-9999px",
    left: coords ? `${coords.left}px` : "-9999px",
    visibility: coords ? "visible" : "hidden",
    background: glass ? "rgba(255, 255, 255, 0.96)" : "#ffffff",
    border: "1px solid #e5e7ec",
    borderRadius: "10px",
    boxShadow: "0 8px 24px rgba(15, 23, 42, 0.12), 0 2px 6px rgba(15, 23, 42, 0.05)",
    color: "#1f2329",
  };

  return createPortal(
    <div
      ref={contentRef}
      role={role}
      aria-orientation={role === "menu" ? "vertical" : undefined}
      data-popover={role === "dialog" ? "true" : undefined}
      data-menu={role === "menu" ? "true" : undefined}
      style={baseStyle}
      className={
        role === "menu"
          ? `min-w-[160px] p-1.5 select-none ${className}`
          : `select-auto ${className}`
      }
      onClick={(e) => e.stopPropagation()}
    >
      {children}
    </div>,
    document.body
  );
}

// ---------------------------------------------------------------------------
// Public Popover Exports (Drop-in replacement for @pikoloo/darwin-ui Popover)
// ---------------------------------------------------------------------------

export function Popover({
  children,
  open,
  onOpenChange,
}: {
  children: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  return (
    <PopupRoot open={open} onOpenChange={onOpenChange} role="dialog">
      {children}
    </PopupRoot>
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
  return (
    <PopupTrigger asChild={asChild} className={className}>
      {children}
    </PopupTrigger>
  );
}

export function PopoverContent({
  children,
  className,
  align = "end",
  side = "bottom",
  sideOffset = 6,
  glass = false,
}: {
  children: ReactNode;
  className?: string;
  align?: Align;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  return (
    <PopupContent
      className={className}
      align={align}
      side={side}
      sideOffset={sideOffset}
      glass={glass}
    >
      {children}
    </PopupContent>
  );
}

// ---------------------------------------------------------------------------
// Public DropdownMenu Exports (Drop-in replacement for darwin-ui DropdownMenu)
// ---------------------------------------------------------------------------

export function DropdownMenu({
  children,
  open,
  onOpenChange,
}: {
  children: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  return (
    <PopupRoot open={open} onOpenChange={onOpenChange} role="menu">
      {children}
    </PopupRoot>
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
  return (
    <PopupTrigger asChild={asChild} className={className}>
      {children}
    </PopupTrigger>
  );
}

export function DropdownMenuContent({
  children,
  className,
  align = "end",
  side = "bottom",
  sideOffset = 6,
  glass = false,
}: {
  children: ReactNode;
  className?: string;
  align?: Align;
  side?: Side;
  sideOffset?: number;
  glass?: boolean;
}) {
  return (
    <PopupContent
      className={className}
      align={align}
      side={side}
      sideOffset={sideOffset}
      glass={glass}
    >
      {children}
    </PopupContent>
  );
}

export function DropdownMenuItem({
  children,
  className = "",
  disabled,
  destructive,
  onSelect,
}: {
  children: ReactNode;
  className?: string;
  disabled?: boolean;
  destructive?: boolean;
  onSelect?: () => void;
}) {
  const { setOpen } = usePopupContext("DropdownMenuItem");

  return (
    <button
      type="button"
      role="menuitem"
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        if (disabled) return;
        setOpen(false);
        onSelect?.();
      }}
      className={`flex w-full items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-[13px] transition-colors outline-none ${
        disabled
          ? "opacity-45 cursor-not-allowed"
          : destructive
            ? "text-[#e53935] hover:bg-[#fef2f2]"
            : "text-[#1f2329] hover:bg-[#f2f4f8]"
      } ${className}`}
    >
      {children}
    </button>
  );
}

// ---------------------------------------------------------------------------
// Lightweight Viewport-Safe Tooltip (Replaces broken darwin-ui FloatingRoot)
// ---------------------------------------------------------------------------

interface TooltipContextValue {
  open: boolean;
  setOpen: (open: boolean) => void;
  triggerRef: RefObject<HTMLElement | null>;
}

const TooltipContext = createContext<TooltipContextValue | null>(null);

export function Tooltip({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLElement | null>(null);
  return (
    <TooltipContext.Provider value={{ open, setOpen, triggerRef }}>
      {children}
    </TooltipContext.Provider>
  );
}

export function TooltipTrigger({
  children,
  asChild,
}: {
  children: ReactNode;
  asChild?: boolean;
}) {
  const ctx = useContext(TooltipContext);
  if (!ctx) return <>{children}</>;

  if (asChild && isValidElement(children)) {
    const child = children as ReactElement<{
      ref?: unknown;
      onMouseEnter?: () => void;
      onMouseLeave?: () => void;
      onFocus?: () => void;
      onBlur?: () => void;
    }>;
    const origRef = (child as unknown as { props: { ref?: unknown }; ref?: unknown }).props?.ref ??
      (child as unknown as { ref?: unknown }).ref;
    return cloneElement(child, {
      ref: (node: HTMLElement | null) => {
        ctx.triggerRef.current = node;
        assignRef(origRef, node);
      },
      onMouseEnter: () => {
        child.props.onMouseEnter?.();
        ctx.setOpen(true);
      },
      onMouseLeave: () => {
        child.props.onMouseLeave?.();
        ctx.setOpen(false);
      },
      onFocus: () => {
        child.props.onFocus?.();
        ctx.setOpen(true);
      },
      onBlur: () => {
        child.props.onBlur?.();
        ctx.setOpen(false);
      },
    });
  }

  return (
    <span
      ref={(node) => {
        ctx.triggerRef.current = node;
      }}
      onMouseEnter={() => ctx.setOpen(true)}
      onMouseLeave={() => ctx.setOpen(false)}
      onFocus={() => ctx.setOpen(true)}
      onBlur={() => ctx.setOpen(false)}
    >
      {children}
    </span>
  );
}

export function TooltipContent({
  children,
  className = "",
}: {
  children: ReactNode;
  glass?: boolean;
  className?: string;
}) {
  const ctx = useContext(TooltipContext);
  const contentRef = useRef<HTMLDivElement | null>(null);
  const [coords, setCoords] = useState<{ top: number; left: number } | null>(null);

  useLayoutEffect(() => {
    if (!ctx?.open) {
      setCoords(null);
      return;
    }
    const triggerEl = ctx.triggerRef.current;
    const contentEl = contentRef.current;
    if (!triggerEl || !contentEl) return;
    const next = computeClampedPosition(
      triggerEl.getBoundingClientRect(),
      contentEl.getBoundingClientRect(),
      "top",
      "center",
      6
    );
    setCoords((prev) =>
      prev && Math.abs(prev.top - next.top) <= 0.5 && Math.abs(prev.left - next.left) <= 0.5
        ? prev
        : next
    );
  }, [ctx?.open, ctx?.triggerRef]);

  if (!ctx?.open || typeof document === "undefined") return null;

  return createPortal(
    <div
      ref={contentRef}
      role="tooltip"
      data-tooltip="true"
      style={{
        position: "fixed",
        zIndex: 10000,
        top: coords ? `${coords.top}px` : "-9999px",
        left: coords ? `${coords.left}px` : "-9999px",
        visibility: coords ? "visible" : "hidden",
        pointerEvents: "none",
        background: "#1f2329",
        color: "#ffffff",
        borderRadius: "6px",
        padding: "5px 10px",
        fontSize: "12px",
        lineHeight: 1.4,
        maxWidth: "280px",
        boxShadow: "0 4px 12px rgba(15, 23, 42, 0.18)",
      }}
      className={className}
    >
      {children}
    </div>,
    document.body
  );
}
