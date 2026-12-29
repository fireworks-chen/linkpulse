import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { LoaderCircle } from "lucide-react";

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "pearl"
  | "dark"
  | "circle"
  | "ghost"
  | "destructive"
  | "default"
  | "outline";

export type ButtonSize = "xs" | "sm" | "md" | "lg" | "icon";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  pill?: boolean;
  fullWidth?: boolean;
  loading?: boolean;
  loadingText?: string;
  children?: ReactNode;
}

function resolveVariantClass(variant: ButtonVariant): string {
  switch (variant) {
    case "primary":
      return "lp-btn-primary";
    case "secondary":
    case "outline":
      return "lp-btn-secondary";
    case "pearl":
    case "default":
      return "lp-btn-pearl";
    case "dark":
      return "lp-btn-dark";
    case "circle":
      return "lp-btn-circle";
    case "ghost":
      return "lp-btn-ghost";
    case "destructive":
      return "lp-btn-destructive";
  }
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    variant = "pearl",
    size = "md",
    pill = false,
    fullWidth = false,
    loading = false,
    loadingText,
    disabled,
    type = "button",
    className = "",
    children,
    ...rest
  },
  ref
) {
  const sizeClass = variant === "circle" ? "" : `lp-btn-size-${size}`;
  const classes = [
    "lp-btn",
    resolveVariantClass(variant),
    sizeClass,
    pill ? "lp-btn-pill" : "",
    fullWidth ? "lp-btn-full" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={classes}
      {...rest}
    >
      {loading && <LoaderCircle size={14} className="animate-spin" aria-hidden="true" />}
      {loading && loadingText ? loadingText : children}
    </button>
  );
});
