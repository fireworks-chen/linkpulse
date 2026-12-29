import { createContext, useCallback, useContext, type ReactNode } from "react";
import { Toast as BaseToast } from "@base-ui/react/toast";
import { CheckCircle2, Info, AlertTriangle, X, XCircle } from "lucide-react";

export type ToastTone = "info" | "success" | "warning" | "error";

export interface ShowToastOptions {
  type?: ToastTone;
  duration?: number;
  description?: string;
}

interface ToastContextValue {
  showToast: (message: string, options?: ShowToastOptions) => void;
}

const ToastContext = createContext<ToastContextValue>({
  showToast: () => {},
});

function ToastIcon({ type }: { type?: string }) {
  switch (type) {
    case "success":
      return <CheckCircle2 size={15} className="text-[#2997ff] shrink-0" />;
    case "error":
      return <XCircle size={15} className="text-[#ff453a] shrink-0" />;
    case "warning":
      return <AlertTriangle size={15} className="text-[#fbbf24] shrink-0" />;
    default:
      return <Info size={15} className="text-[#2997ff] shrink-0" />;
  }
}

function ToastBridgeAndViewport({ children }: { children: ReactNode }) {
  const manager = BaseToast.useToastManager();

  const showToast = useCallback(
    (message: string, options?: ShowToastOptions) => {
      if (typeof document === "undefined") return;
      manager.add({
        title: message,
        description: options?.description,
        type: options?.type ?? "info",
        timeout: options?.duration ?? 3200,
      });
    },
    [manager]
  );

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      {typeof document !== "undefined" && (
        <BaseToast.Portal>
          <BaseToast.Viewport className="lp-toast-viewport" aria-label="系统提示">
            {manager.toasts.map((toast) => (
              <BaseToast.Root
                key={toast.id}
                toast={toast}
                data-type={toast.type ?? "info"}
                className="lp-toast-root"
              >
                <ToastIcon type={toast.type} />
                <BaseToast.Content className="min-w-0 flex-1">
                  {toast.title && (
                    <BaseToast.Title className="text-[13px] font-normal text-white leading-snug">
                      {toast.title}
                    </BaseToast.Title>
                  )}
                  {toast.description && (
                    <BaseToast.Description className="text-[12px] text-[#cccccc] mt-0.5">
                      {toast.description}
                    </BaseToast.Description>
                  )}
                </BaseToast.Content>
                <BaseToast.Close aria-label="关闭提示" className="lp-toast-close">
                  <X size={13} />
                </BaseToast.Close>
              </BaseToast.Root>
            ))}
          </BaseToast.Viewport>
        </BaseToast.Portal>
      )}
    </ToastContext.Provider>
  );
}

export function ToastProvider({ children }: { children: ReactNode }) {
  return (
    <BaseToast.Provider timeout={3200} limit={4}>
      <ToastBridgeAndViewport>{children}</ToastBridgeAndViewport>
    </BaseToast.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
