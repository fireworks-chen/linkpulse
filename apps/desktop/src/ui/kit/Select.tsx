import { Select as BaseSelect } from "@base-ui/react/select";
import { Check, ChevronDown } from "lucide-react";

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface SelectProps {
  value: string;
  options: readonly SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  "aria-label"?: string;
  onValueChange?: (value: string) => void;
  onChange?: (event: { target: { value: string } }) => void;
}

export function Select({
  value,
  options,
  placeholder,
  disabled,
  className = "",
  "aria-label": ariaLabel,
  onValueChange,
  onChange,
}: SelectProps) {
  const activeOption = options.find((opt) => opt.value === value);
  const items = options.map((opt) => ({ value: opt.value, label: opt.label }));

  return (
    <BaseSelect.Root
      value={value}
      items={items}
      disabled={disabled}
      onValueChange={(next) => {
        if (next === null || next === undefined) return;
        const nextStr = String(next);
        onValueChange?.(nextStr);
        onChange?.({ target: { value: nextStr } });
      }}
    >
      <BaseSelect.Trigger
        aria-label={ariaLabel}
        className={`lp-select-trigger ${className}`.trim()}
      >
        <BaseSelect.Value placeholder={placeholder}>
          {activeOption?.label ?? placeholder ?? value}
        </BaseSelect.Value>
        <BaseSelect.Icon className="text-[var(--lp-ink-48)] inline-flex items-center">
          <ChevronDown size={14} />
        </BaseSelect.Icon>
      </BaseSelect.Trigger>
      <BaseSelect.Portal>
        <BaseSelect.Positioner sideOffset={6} alignItemWithTrigger={false} className="lp-positioner">
          <BaseSelect.Popup className="lp-select-popup">
            <BaseSelect.List>
              {options.map((opt) => (
                <BaseSelect.Item
                  key={opt.value}
                  value={opt.value}
                  disabled={opt.disabled}
                  className="lp-select-item"
                >
                  <BaseSelect.ItemText>{opt.label}</BaseSelect.ItemText>
                  <BaseSelect.ItemIndicator className="text-[var(--lp-primary)] inline-flex items-center">
                    <Check size={14} />
                  </BaseSelect.ItemIndicator>
                </BaseSelect.Item>
              ))}
            </BaseSelect.List>
          </BaseSelect.Popup>
        </BaseSelect.Positioner>
      </BaseSelect.Portal>
    </BaseSelect.Root>
  );
}
