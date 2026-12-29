import { createContext, useContext, type ReactNode } from "react";
import { Tabs as BaseTabs } from "@base-ui/react/tabs";

type TabsAppearance = "pills" | "segment";

const TabsAppearanceContext = createContext<TabsAppearance>("pills");

export function Tabs({
  value,
  defaultValue,
  onValueChange,
  appearance = "pills",
  className = "",
  children,
}: {
  value?: string;
  defaultValue?: string;
  onValueChange?: (value: string) => void;
  appearance?: TabsAppearance;
  className?: string;
  children: ReactNode;
}) {
  return (
    <TabsAppearanceContext.Provider value={appearance}>
      <BaseTabs.Root
        value={value}
        defaultValue={defaultValue}
        onValueChange={(next) => {
          if (next !== null && next !== undefined) {
            onValueChange?.(String(next));
          }
        }}
        className={className}
      >
        {children}
      </BaseTabs.Root>
    </TabsAppearanceContext.Provider>
  );
}

export function TabsList({
  className = "",
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  const appearance = useContext(TabsAppearanceContext);
  const base = appearance === "segment" ? "lp-tabs-list-segment" : "lp-tabs-list-pills";
  return <BaseTabs.List className={`${base} ${className}`.trim()}>{children}</BaseTabs.List>;
}

export function TabsTrigger({
  value,
  disabled,
  className = "",
  children,
}: {
  value: string;
  disabled?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const appearance = useContext(TabsAppearanceContext);
  const base = appearance === "segment" ? "lp-tab-segment" : "lp-tab-pill";
  return (
    <BaseTabs.Tab
      value={value}
      disabled={disabled}
      className={`${base} ${className}`.trim()}
    >
      {children}
    </BaseTabs.Tab>
  );
}

export function TabsContent({
  value,
  className = "",
  children,
}: {
  value: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <BaseTabs.Panel value={value} className={className}>
      {children}
    </BaseTabs.Panel>
  );
}
