# 瞬连（LinkPulse）跨平台超低延迟远控系统 — 架构设计基线

> 本文件归档自项目立项拍板方案，是研发阶段的产品边界、视觉规范、技术栈选型与性能预算基线。

## 1. 产品定位与边界

打造一款**类似网易 UU 远程产品体验、融合苹果极简克制美学**的个人跨平台超低延迟远程桌面软件：
- **核心体验**：用户在各端登录同一账号后，自动发现并展示本人名下设备（在线/离线状态），**免输 IP、免输 PIN 码、一键秒连桌面**。
- **v1 明确不做**：不做远程协助（临时设备码/分享给他人控制）；主界面**不单独罗列应用或单窗口列表**。
- **网络演进策略**：
  - **v1（MVP）**：聚焦 **局域网（LAN）直连**（mDNS 局域网发现 + 轻量控制面账号设备注册），先打磨极致画质、延迟和界面动效。
  - **v2（外网扩展）**：底层通过抽象传输层无缝接入 **P2P 打洞（EasyTier / ICE+STUN）+ 自有服务器中继兜底**，上层 UI 和串流内核零改动。

### 四端角色与性能指标

| 平台 | 主控（控制别人） | 被控（被别人控制） | 性能与体验优先级 |
| :--- | :---: | :---: | :--- |
| **Windows** | 支持 | **核心重点支持** | **极致低延迟**：局域网端到端 ≤ 15ms，4K 120/144Hz、HEVC/AV1、真彩 4:4:4、动态虚拟屏 |
| **macOS** | **重点支持** | 基础支持 | 主控极致低延迟（Metal 硬解）；被控锁定 macOS 14+（1080P/2K 60fps 流畅办公） |
| **iOS / iPadOS** | 支持 | **不做** | 纯主控，原生硬解，横屏全屏操控 + 侧边悬浮工具栏 + 底部快捷键条 |
| **Android** | 支持 | **不做** | 纯主控，原生低延迟硬解，横屏全屏操控 + 侧边悬浮工具栏 + 底部快捷键条 |

## 2. 视觉设计规范（Apple 浅色蓝白克制体系）

- **固定配色**：画布底色 `#F5F5F7`、卡片白 `#FFFFFF`、浅灰容器 `#EFEFF4` / `#E5E5EA`、`1px` 细分割线 `#D8D8DF`；主色 Apple 系统蓝 `#0066CC`、在线绿 `#1D8348`（底色 `#E8F8EE`）、断开红 `#D70015`、远程会话悬浮栏深空灰 `#1C1C1E`。
- **动效曲线**：短促克制的类弹簧动效（`200–320ms`，`cubic-bezier(0.32, 0.72, 0, 1)` 与开关弹簧 `cubic-bezier(0.34, 1.56, 0.64, 1)`）。
- **设计参考**：Stitch 项目 ID `7356578780177931268`。

## 3. 技术栈与架构红线

- **共享核心 SDK（Rust）**：`linkpulse-proto` + `linkpulse-core` + `linkpulse-stream`，移动端通过 **UniFFI** 导出 Swift/Kotlin 绑定，桌面端由 Tauri Rust 原生直调。
- **桌面主界面（Win + macOS）**：Tauri 2（React + TypeScript + Tailwind + Motion）；macOS 启用 `window-vibrancy`，Windows 11 启用 Mica。
- **桌面远程画布（不可逾越的架构红线）**：**严禁在 WebView 内播放远程视频流**。点击「进入桌面」后，由 Rust 侧 `linkpulse-player-native` 弹出独立纯原生 GPU 窗口（Win32 + D3D11 + Raw Input；macOS NSWindow + Metal + VideoToolbox + CGEvent）。
- **开源协议与串流内核路线（GPL-3.0）**：
  - Windows 被控引擎：集成/托管 **Apollo**（Sunshine 分支 + 内置已签名 `SudoVDA` 虚拟显示器驱动）；
  - 四端主控协议：封装 **`moonlight-common-c`**（使用其自带的定制 ENet 子模块，勿替换为系统 libenet）；
  - macOS 被控引擎：锁定 macOS 14+，基于 `ScreenCaptureKit` + `VideoToolbox` 实现兼容同一 Moonlight 协议的轻量被控端；
  - 控制平面服务端：Rust `Axum` + SQLite/Postgres，负责账号鉴权、设备在线注册、静默证书配对与临时会话签发。

## 4. 局域网端到端延迟预算（目标 ≤ 15ms）

| 环节 | 目标耗时 | 强制工程要求 |
| :--- | :---: | :--- |
| 画面采集 | 1 ~ 2 ms | DXGI / ScreenCaptureKit 显存直取，禁止 GDI / CPU 截屏 |
| GPU 硬件编码 | 2 ~ 4 ms | 关闭 B 帧、开启 Ultra-Low-Latency、Intra-Refresh |
| 局域网传输 | 1 ~ 2 ms | 媒体流纯 UDP + 轻量 FEC；键鼠/文件走独立可靠通道 |
| 客户端硬解 | 2 ~ 4 ms | 原生硬解（D3D11VA / VideoToolbox / MediaCodec 低延迟），禁止囤帧 |
| GPU 直出渲染 | 1 ~ 3 ms | 原生窗口零拷贝 SwapChain / Metal / Surface 直出，关闭多余 VSync 队列 |
| **端到端合计** | **7 ~ 15 ms** | **逼近本地显示器直连手感** |
