import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  Badge,
  Button,
  DataTableRegion,
  Dialog,
  DialogBody,
  DialogContent,
  DialogHeader,
  DialogTitle,
  HardwareDisplayStage,
  Input,
  Kbd,
  Select,
  Slider,
  StatusPill,
  Switch,
  Tabs,
  TabsList,
  TabsTrigger,
  ToolWindowChrome,
  UiKitProvider,
  UtilityCard,
} from "./index";

describe("LinkPulse Apple UI Kit (@base-ui/react + Stitch DESIGN.md)", () => {
  it("renders all Apple button variants, pill inputs, badges, status pills, and kbd chips", () => {
    const html = renderToStaticMarkup(
      <UiKitProvider>
        <UtilityCard>
          <Button variant="primary">进入桌面</Button>
          <Button variant="secondary">如何添加设备</Button>
          <Button variant="pearl" pill>
            断开远控
          </Button>
          <Button variant="dark">工具操作</Button>
          <Button variant="circle" aria-label="更多">
            ⋮
          </Button>
          <Input placeholder="请输入设备ID" />
          <Badge variant="primary">本机</Badge>
          <StatusPill online />
          <StatusPill online={false} />
          <Kbd>Ctrl</Kbd>
        </UtilityCard>
      </UiKitProvider>
    );

    expect(html).toContain("lp-btn-primary");
    expect(html).toContain("lp-btn-secondary");
    expect(html).toContain("lp-btn-pearl");
    expect(html).toContain("lp-btn-dark");
    expect(html).toContain("lp-btn-circle");
    expect(html).toContain("lp-input");
    expect(html).toContain("lp-status-pill-on");
    expect(html).toContain("lp-status-pill-off");
    expect(html).toContain("lp-kbd");
    expect(html).toContain("进入桌面");
  });

  it("renders Base UI Switch, Select, Tabs, Slider, and SSR-safe Dialog cleanly", () => {
    const html = renderToStaticMarkup(
      <UiKitProvider>
        <Switch checked aria-label="允许远程" />
        <Select
          value="temporary"
          options={[
            { value: "temporary", label: "仅使用临时验证码" },
            { value: "manual_only", label: "手动确认连接" },
          ]}
        />
        <Tabs value="general" appearance="pills">
          <TabsList>
            <TabsTrigger value="general">常规</TabsTrigger>
            <TabsTrigger value="security">安全</TabsTrigger>
          </TabsList>
        </Tabs>
        <Slider value={72} aria-label="音量" />
        <Dialog open>
          <DialogContent size="md">
            <DialogHeader>
              <DialogTitle>添加映射规则</DialogTitle>
            </DialogHeader>
            <DialogBody>表单内容</DialogBody>
          </DialogContent>
        </Dialog>
      </UiKitProvider>
    );

    expect(html).toContain("lp-switch");
    expect(html).toContain("lp-select-trigger");
    expect(html).toContain("仅使用临时验证码");
    expect(html).toContain("lp-tab-pill");
    expect(html).toContain("lp-slider-root");
    expect(html).toContain('role="dialog"');
    expect(html).toContain("添加映射规则");
  });

  it("renders HardwareDisplayStage, DataTableRegion, and ToolWindowChrome cleanly", () => {
    const html = renderToStaticMarkup(
      <UiKitProvider>
        <ToolWindowChrome title="瞬连 LinkPulse — 文件传输" />
        <HardwareDisplayStage
          online
          screenContent={<span>macOS 26</span>}
          actions={<Button variant="primary">进入桌面</Button>}
        />
        <DataTableRegion label="映射列表">
          <table className="lp-table">
            <thead>
              <tr>
                <th>名称</th>
              </tr>
            </thead>
          </table>
        </DataTableRegion>
      </UiKitProvider>
    );

    expect(html).toContain("lp-global-nav");
    expect(html).toContain("瞬连 LinkPulse — 文件传输");
    expect(html).toContain("lp-device-stage");
    expect(html).toContain("lp-hardware-display");
    expect(html).toContain('role="region"');
    expect(html).toContain('tabindex="0"');
  });
});
