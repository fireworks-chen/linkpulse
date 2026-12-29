import { createContext, useContext, useRef, type HTMLAttributes, type ReactNode } from "react";
import { Dialog as BaseDialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";

interface DialogStateContextValue {
  open: boolean;
  onClose?: () => void;
}

const DialogStateContext = createContext<DialogStateContextValue>({ open: false });

export function Dialog({
  open = false,
  onOpenChange,
  children,
}: {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
}) {
  return (
    <DialogStateContext.Provider
      value={{
        open,
        onClose: () => onOpenChange?.(false),
      }}
    >
      <BaseDialog.Root open={open} onOpenChange={(next) => onOpenChange?.(next)}>
        {children}
      </BaseDialog.Root>
    </DialogStateContext.Provider>
  );
}

export function DialogContent({
  size = "sm",
  glass: _glass,
  className = "",
  children,
}: {
  size?: "sm" | "md" | "lg";
  glass?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const { open } = useContext(DialogStateContext);
  const popupRef = useRef<HTMLDivElement | null>(null);
  const sizeClass =
    size === "lg" ? "lp-dialog-lg" : size === "md" ? "lp-dialog-md" : "lp-dialog-sm";

  // SSR-safe rendering for Vitest `renderToStaticMarkup` without needing mocks
  if (typeof document === "undefined") {
    if (!open) return null;
    return (
      <div role="dialog" aria-modal="true" className={`lp-dialog-popup ${sizeClass} ${className}`.trim()}>
        {children}
      </div>
    );
  }

  return (
    <BaseDialog.Portal>
      <BaseDialog.Backdrop className="lp-dialog-backdrop" />
      <BaseDialog.Viewport className="lp-dialog-viewport">
        <BaseDialog.Popup
          ref={popupRef}
          tabIndex={-1}
          initialFocus={(openType) => {
            if (openType === "keyboard") return true;
            const autoFocusEl = popupRef.current?.querySelector<HTMLElement>(
              "input[autofocus], textarea[autofocus], [data-autofocus]"
            );
            return autoFocusEl ?? popupRef.current;
          }}
          className={`lp-dialog-popup ${sizeClass} ${className}`.trim()}
        >
          {children}
        </BaseDialog.Popup>
      </BaseDialog.Viewport>
    </BaseDialog.Portal>
  );
}

export function DialogHeader({
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement> & { children?: ReactNode }) {
  return (
    <div className={`lp-dialog-header ${className}`.trim()} {...rest}>
      {children}
    </div>
  );
}

export function DialogTitle({
  className = "",
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  if (typeof document === "undefined") {
    return <h2 className={`lp-dialog-title ${className}`.trim()}>{children}</h2>;
  }
  return <BaseDialog.Title className={`lp-dialog-title ${className}`.trim()}>{children}</BaseDialog.Title>;
}

export function DialogDescription({
  className = "",
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  if (typeof document === "undefined") {
    return <p className={`lp-dialog-desc ${className}`.trim()}>{children}</p>;
  }
  return (
    <BaseDialog.Description className={`lp-dialog-desc ${className}`.trim()}>
      {children}
    </BaseDialog.Description>
  );
}

export function DialogBody({
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement> & { children?: ReactNode }) {
  return (
    <div className={`lp-dialog-body ${className}`.trim()} {...rest}>
      {children}
    </div>
  );
}

export function DialogFooter({
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement> & { children?: ReactNode }) {
  return (
    <div className={`lp-dialog-footer ${className}`.trim()} {...rest}>
      {children}
    </div>
  );
}

export function DialogClose({
  className = "",
  children,
  ariaLabel = "关闭弹窗",
}: {
  className?: string;
  children?: ReactNode;
  ariaLabel?: string;
}) {
  const { onClose } = useContext(DialogStateContext);
  if (typeof document === "undefined") {
    return (
      <button
        type="button"
        aria-label={ariaLabel}
        onClick={onClose}
        className={`lp-dialog-close ${className}`.trim()}
      >
        {children ?? <X size={15} />}
      </button>
    );
  }
  return (
    <BaseDialog.Close
      aria-label={ariaLabel}
      className={`lp-dialog-close ${className}`.trim()}
    >
      {children ?? <X size={15} />}
    </BaseDialog.Close>
  );
}
