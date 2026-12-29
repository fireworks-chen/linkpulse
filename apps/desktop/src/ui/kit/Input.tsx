import { forwardRef, type InputHTMLAttributes } from "react";

export interface InputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "size"> {
  inputSize?: "sm" | "md" | "lg";
  rounded?: "pill" | "md";
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { inputSize = "md", rounded = "pill", className = "", ...rest },
  ref
) {
  const classes = [
    "lp-input",
    inputSize === "sm" ? "lp-input-sm" : inputSize === "lg" ? "lp-input-lg" : "",
    rounded === "md" ? "lp-input-md-radius" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return <input ref={ref} className={classes} {...rest} />;
});
