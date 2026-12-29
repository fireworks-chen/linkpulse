import { Switch as BaseSwitch } from "@base-ui/react/switch";

export interface SwitchProps {
  checked?: boolean;
  defaultChecked?: boolean;
  disabled?: boolean;
  id?: string;
  name?: string;
  className?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  onChange?: (checked: boolean) => void;
  onCheckedChange?: (checked: boolean) => void;
}

export function Switch({
  checked,
  defaultChecked,
  disabled,
  id,
  name,
  className = "",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  onChange,
  onCheckedChange,
}: SwitchProps) {
  return (
    <BaseSwitch.Root
      id={id}
      name={name}
      checked={checked}
      defaultChecked={defaultChecked}
      disabled={disabled}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      onCheckedChange={(next) => {
        onChange?.(next);
        onCheckedChange?.(next);
      }}
      className={`lp-switch ${className}`.trim()}
    >
      <BaseSwitch.Thumb className="lp-switch-thumb" />
    </BaseSwitch.Root>
  );
}
