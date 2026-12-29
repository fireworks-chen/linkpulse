import { Slider as BaseSlider } from "@base-ui/react/slider";

export interface SliderProps {
  value: number;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  className?: string;
  "aria-label"?: string;
  onValueChange?: (value: number) => void;
}

export function Slider({
  value,
  min = 0,
  max = 100,
  step = 1,
  disabled,
  className = "",
  "aria-label": ariaLabel,
  onValueChange,
}: SliderProps) {
  return (
    <BaseSlider.Root
      value={value}
      min={min}
      max={max}
      step={step}
      disabled={disabled}
      aria-label={ariaLabel}
      onValueChange={(next) => {
        const num = Array.isArray(next) ? next[0] : next;
        if (typeof num === "number") {
          onValueChange?.(num);
        }
      }}
      className={`lp-slider-root ${className}`.trim()}
    >
      <BaseSlider.Control className="lp-slider-control">
        <BaseSlider.Track className="lp-slider-track">
          <BaseSlider.Indicator className="lp-slider-indicator" />
          <BaseSlider.Thumb className="lp-slider-thumb" />
        </BaseSlider.Track>
      </BaseSlider.Control>
    </BaseSlider.Root>
  );
}
