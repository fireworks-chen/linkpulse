import { createElement, type ReactNode } from "react";
import { TooltipProvider } from "./Overlays";
import { ToastProvider } from "./Toast";

export { Button, type ButtonProps, type ButtonSize, type ButtonVariant } from "./Button";
export { Input, type InputProps } from "./Input";
export {
  Badge,
  DataTableRegion,
  HardwareDisplayStage,
  Kbd,
  StatusPill,
  UtilityCard,
  type BadgeVariant,
} from "./Primitives";
export { Switch, type SwitchProps } from "./Switch";
export { Select, type SelectOption, type SelectProps } from "./Select";
export { Tabs, TabsContent, TabsList, TabsTrigger } from "./Tabs";
export {
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./Dialog";
export {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "./Overlays";
export { Slider, type SliderProps } from "./Slider";
export { ToastProvider, useToast, type ShowToastOptions, type ToastTone } from "./Toast";
export { ToolWindowChrome } from "./ToolWindowChrome";
export {
  detectDesktopPlatform,
  isMacPlatform,
  isWindowsPlatform,
  syncDocumentPlatform,
  type DesktopPlatform,
} from "./platform";

/** Root provider replacing the 4 legacy darwin-ui providers with Base UI Tooltip + Toast. */
export function UiKitProvider({ children }: { children: ReactNode }) {
  return createElement(TooltipProvider, null, createElement(ToastProvider, null, children));
}
