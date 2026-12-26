# 瞬连 LinkPulse

> 跨平台超低延迟个人远程桌面系统 — 融合 Apple 极简克制美学与网易 UU 远程顺手交互体验。  
> 开源协议：**GPL-3.0-or-later**

---

## 核心特性与设计原则

- **同账号免 PIN 一键秒连**：各端登录同一账号后自动发现本人名下设备与在线状态，免输 IP、免输 4 位 PIN 码，点击「进入桌面」即刻建连。
- **架构解耦与性能红线**：
  - 桌面端使用 **Tauri 2（React + TypeScript + Tailwind + Motion）** 提供统一高颜值主界面（Windows + macOS 共用 1 套前端）。
  - **所有远程画面严禁在 WebView 内播放**：点击「进入桌面」后，由 Rust 侧直接拉起纯原生 GPU 串流窗口（Windows `Direct3D 11 + D3D11VA/NVDEC`、macOS `NSWindow + Metal + VideoToolbox`）实现显存零拷贝渲染。
- **成熟开源串流内核 + 自研控制面**：
  - **Windows 被控**：集成/托管 **Apollo**（Sunshine 分支 + 内置已签名 `SudoVDA` 虚拟显示器驱动），起步即获 4K 120/144Hz、HEVC/AV1、4:4:4 真彩、动态匹配分辨率与隐私黑屏。
  - **四端串流协议**：通过 `linkpulse-stream` 封装 `moonlight-common-c`（及自带定制 ENet 子模块）向各端原生硬解管线喂流。
  - **macOS 被控（14+）**：基于 `ScreenCaptureKit` + `VideoToolbox` 实现兼容 Moonlight 协议的轻量被控守护进程。
  - **自研 Control Server & `linkpulse-core`**：接管账号鉴权、设备在线注册、局域网 mDNS 发现、证书静默自动配对，以及 v2 外网 P2P 打洞（EasyTier / ICE+STUN + 中继兜底）。

---

## 仓库目录结构

```text
linkpulse/
├── Cargo.toml                     # Rust Workspace 根配置
├── docs/
│   ├── architecture.md            # 系统架构与研发路线图
│   └── protocol.md                # 信令 JSON、ConnectionCandidate 与媒体/输入协议定义
├── server/                        # Control Plane 控制面 (Rust Axum)
├── crates/
│   ├── linkpulse-proto/           # 共享数据结构、信令消息、输入事件协议
│   ├── linkpulse-core/            # 账号客户端、mDNS 发现、会话管理、可插拔传输层 (v1 LAN / v2 P2P)
│   ├── linkpulse-stream/          # moonlight-common-c (+定制 ENet) FFI 桥接层
│   ├── linkpulse-host-win/        # Windows 被控托管服务 (Apollo + SudoVDA + 静默证书注入)
│   ├── linkpulse-host-mac/        # macOS 14+ 被控守护 (ScreenCaptureKit + VideoToolbox)
│   ├── linkpulse-player-native/   # 桌面端纯原生 GPU 串流窗口 (Win D3D11 / Mac Metal)
│   └── linkpulse-ffi/             # UniFFI 导出层 (面向 iOS Swift & Android Kotlin)
└── apps/
    ├── desktop/                   # Tauri 2 桌面端 (Win + macOS 共用)
    ├── ios/                       # SwiftUI 原生 iOS/iPadOS 主控工程 (Phase 4)
    └── android/                   # Kotlin Jetpack Compose 原生 Android 主控工程 (Phase 4)
```

---

## 快速开始

### 1. 环境要求

- **macOS**：Xcode Command Line Tools（`xcode-select --install`）、Node.js 22.21+ / 24 LTS、pnpm、Rust 1.80+
- **Windows**：Visual Studio 2022 C++ Build Tools、WebView2 Runtime、Node.js 22.21+ / 24 LTS、pnpm、Rust 1.80+

### 2. 运行桌面端原型

```bash
# 安装前端依赖
pnpm install

# 仅启动前端 Vite 开发预览
pnpm dev:desktop

# 启动完整 Tauri 2 原生桌面应用
pnpm tauri:dev
```

### 3. 检查 Rust Workspace

```bash
cargo check --workspace
```

---

## 研发路线图

- [x] **Phase 0**：Monorepo 架构脚手架 + Tauri 2 桌面端界面原型（1:1 还原 Stitch 视觉稿）
- [ ] **Phase 1**：Control Server（Axum）+ 局域网 mDNS 发现 + 实时 RTT 测算与 WOL 唤醒
- [ ] **Phase 2**：Windows Apollo 被控托管 + 桌面纯原生 Metal / D3D11 串流窗口闭环（目标局域网 ≤ 15ms）
- [ ] **Phase 3**：macOS 14+ ScreenCaptureKit 被控守护补齐
- [ ] **Phase 4**：iOS（SwiftUI）& Android（Compose）原生主控端通过 UniFFI 接入
- [ ] **Phase 5（v2）**：传输层无缝接入 EasyTier / ICE+STUN 外网 P2P 打洞与自建中继兜底

---

## 开源协议

本项目基于 [GNU General Public License v3.0](LICENSE) 开源。
