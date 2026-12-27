import { useId, useState, type ReactNode } from "react";
import {
  Button,
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogHeader,
  DialogTitle,
  Tabs,
  TabsList,
  TabsTrigger,
  useToast,
} from "@pikoloo/darwin-ui";
import { LayoutGroup } from "motion/react";
import { Activity, Check, Copy, Smartphone, Tablet, type LucideIcon } from "lucide-react";
import { DeviceOsIcon } from "../components/BrandMark";
import type { MockOs } from "./types";

export function Mark() {
  return (
    <span className="brand">
      <Activity size="74%" strokeWidth={2.6} />
    </span>
  );
}

export function OsTile({
  os,
  online = true,
  tablet,
  size = "md",
}: {
  os: MockOs;
  online?: boolean;
  tablet?: boolean;
  size?: "sm" | "md" | "lg";
}) {
  const Icon = tablet ? Tablet : Smartphone;
  return (
    <span className={`os-tile ${size} ${os} ${online ? "" : "muted"}`}>
      {os === "ios" || os === "android" ? (
        <Icon />
      ) : (
        <DeviceOsIcon os={os} active={false} offline={!online} />
      )}
    </span>
  );
}

export function Status({ online, label }: { online: boolean; label?: string }) {
  return (
    <span className="status">
      <i className={online ? "dot live" : "dot"} />
      {label || (online ? "在线" : "离线")}
    </span>
  );
}

export function IconButton({
  icon: Icon,
  title,
  onClick,
  active,
  disabled,
}: {
  icon: LucideIcon;
  title: string;
  onClick: () => void;
  active?: boolean;
  disabled?: boolean;
}) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      className="icon-btn"
      title={title}
      aria-label={title}
      aria-pressed={active}
      onClick={onClick}
      disabled={disabled}
    >
      <Icon size={17} />
    </Button>
  );
}

export function CopyButton({ text, title = "复制设备 ID" }: { text: string; title?: string }) {
  const { showToast } = useToast();
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      showToast("无法访问剪贴板，请检查权限。", { type: "error" });
    }
  }
  return (
    <IconButton
      title={copied ? "已复制" : title}
      icon={copied ? Check : Copy}
      onClick={copy}
      active={copied}
    />
  );
}

export function Segment<T extends string>({
  value,
  items,
  onChange,
}: {
  value: T;
  items: readonly T[];
  onChange: (v: T) => void;
}) {
  const id = useId();
  return (
    <LayoutGroup id={id}>
      <Tabs value={value} onValueChange={(v) => onChange(v as T)} className="segment">
        <TabsList>
          {items.map((k) => (
            <TabsTrigger key={k} value={k}>
              {k}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
    </LayoutGroup>
  );
}

export function Sheet({
  title,
  open,
  close,
  children,
}: {
  title: string;
  open: boolean;
  close: () => void;
  children: ReactNode;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) close();
      }}
    >
      <DialogContent size="sm" glass className="sheet">
        <DialogClose />
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        <DialogBody>{children}</DialogBody>
      </DialogContent>
    </Dialog>
  );
}

export const qualities = ["流畅", "均衡", "原画"] as const;
export function formatId(raw: string) {
  return (
    raw
      .replace(/\D/g, "")
      .slice(0, 9)
      .match(/.{1,3}/g)
      ?.join(" ") ?? ""
  );
}
