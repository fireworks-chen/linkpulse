# 瞬连（LinkPulse）全端一体化融合架构与苹果降级方案（Swarm + Codex 联合评审）

> [!IMPORTANT]
> 本方案由 **3 位架构专项 Agent**（Windows 去壳内核、macOS 实查与降级、产品/协议/移动端）联合本地 **Codex (`gpt-6.3-astra`) 独立二审顾问** 基于仓库实码与上游 `ClassicOldSong/Apollo`、`LizardByte/Sunshine`（`master b140175ee1`）源码实查共同收敛产出。当前仅做方案论证与拍板，**未改动任何仓库代码**。

---

## 一、核心拍板结论（一页速览）

面向小白打造类似**网易 UU 远程**的个人超低延迟远控软件，四方评审达成高度一致，并针对原有交接文档提出 **3 项关键基线修正**：

| 决策域 | 推荐方案 | 相比原基线的关键调整 |
| :--- | :--- | :--- |
| **产品形态** | Win / macOS **各仅一个「瞬连 LinkPulse」应用**（主控 + 被控融合），对外**彻底零 Apollo / Sunshine 界面、托盘、Web UI 或独立软件痕迹** | 告别官方安装器外挂，转为内部隐藏引擎 + `LinkPulseService` |
| **网络与账号** | **LAN-First 零账号零服务器开箱即用**：打开直达设备页，局域网自动发现 + 首次本机弹窗/扫码确认 + 证书固定；**Control Server 与账号降级为可选插件** | **修正原红线①**：取消「必须同账号登录才能局域网连接」的前置门槛 |
| **Windows 被控** | **极薄 Fork Apollo（<300 行补丁，5 个原子 Commit）** 编为内部无头 `linkpulse-engine.exe` + 自研 Rust `LinkPulseService.exe` + 原样打包 SudoVDA 驱动 + 独立端口基址（如 `48189`） | 解决现有 47990 Web UI 暴露、第 2 台设备权限陷阱、端口冲突与锁屏 Session 0 问题 |
| **Windows 主控** | `crates/linkpulse-player-native/src/sys_windows.rs`：**极简纯解码 `libavcodec` (`D3D11VA`) + D3D11 零拷贝 SwapChain + Raw Input + `libopus`/WASAPI + Direct2D HUD** | **避大坑**：放弃纯 Media Foundation（Win11 默认无 HEVC/Opus Store 扩展会黑屏/静音） |
| **macOS 被控** | **不从零重写 Moonlight 服务端！** 采用 **「原生外壳（`linkpulse-host-mac`）+ 裁剪去壳 `LizardByte/Sunshine`（arm64，无 Qt6/WebUI/付费手柄）」** + **五维分层降级策略** | **修正原红线②**：取消「Phase 3 必须纯从零自研 Moonlight 协议服务端」，先 2–4 周出高稳版再按需下沉 |
| **手机端 (iOS/Android)** | **纯主控、绝不做被控**；共享 Rust 核心（**UniFFI 控制面 + 零拷贝 C-ABI/JNI 媒体与触控热路径**）+ SwiftUI/Metal/VT & Compose/`SurfaceView`/Oboe | 解决 iOS Multicast Entitlement 门槛与 `TextureView` 额外帧延迟 |
| **未来外网 P2P** | 现阶段只留 **5 个架构钩子**（`PreparedRoute` + RAII `RouteLease` + 设备密码学身份锚点 + 路径驱动 MTU/码率）；v2 优先验证 **无 TUN 用户态隧道 / EasyTier / 中继** | **修正原红线③**：承认 `moonlight-common-c` 自行建多路 Socket，不能直塞裸 ICE Socket，提前做完整路径抽象 |

---

## 二、总体融合架构图

```mermaid
flowchart TB
    subgraph Apps["四端统一应用（对外 100% 仅瞬连品牌）"]
        WinApp["Windows 瞬连.exe\n(Tauri 2 UI + 唯一托盘 + 原生 D3D11 主控窗)"]
        MacApp["macOS 瞬连.app\n(Tauri 2 UI + 菜单栏 + 原生 Metal 主控窗)"]
        MobileApp["iOS / Android 瞬连\n(纯主控 · SwiftUI/Compose + Metal/SurfaceView)"]
    end

    subgraph SharedCore["Rust 共享核心 (linkpulse-core + linkpulse-stream)"]
        Dir["DeviceDirectory\n(本地信任 ∪ mDNS/广播 ∪ 可选账号云目录)"]
        Trust["TrustStore\n(X.509 SPKI 指纹固定 · DPAPI/Keychain)"]
        Broker["PairingBroker\n(局域网一键确认 SAS | 扫码 OTP | 可选账号静默)"]
        Route["TransportLayer → PreparedRoute\n(v1 LAN 直连 | v2 虚拟网/用户态隧道+中继)"]
        ML["moonlight-common-c + 定制 ENet\n(RTSP / UDP RTP+FEC / AES-GCM / Input)"]
    end

    subgraph WinHost["Windows 私有被控层 (对用户不可见)"]
        WinSvc["LinkPulseService.exe (Rust · Session 0 SYSTEM)\nNamed Pipe \\\\.\\pipe\\LinkPulse.HostCtrl"]
        WinEng["linkpulse-engine.exe (去壳 Apollo · 127.0.0.1:0 Bearer)\nDXGI + NVENC/AMF/QSV + SudoVDA"]
    end

    subgraph MacHost["macOS 私有被控层 (单 .app 内)"]
        MacCtrl["linkpulse-host-mac (主进程外壳)\n权限状态机 + 降级编排 + 可选虚拟屏"]
        MacEng["linkpulse-engine-mac (去壳 Sunshine arm64)\nScreenCaptureKit + VideoToolbox + CoreAudio Tap"]
    end

    WinApp --> SharedCore
    MacApp --> SharedCore
    MobileApp --> SharedCore
    WinApp <-->|"Named Pipe (严格 DACL)"| WinSvc
    WinSvc --> WinEng
    MacApp --> MacCtrl
    MacCtrl --> MacEng
    ML <-->|"GameStream / RTSP / UDP RTP+FEC"| WinEng
    ML <-->|"GameStream / RTSP / UDP RTP+FEC"| MacEng
```

---

## 三、深度专题 1：Windows 主控/被控融合、Apollo 去壳与极致待机

### 3.1 必须先纠偏的两个硬核实查事实
1. **SudoVDA 签名真相（实查本机 `C:\Program Files\Apollo\drivers\sudovda\`）**：
   - `SudoVDA.dll`（83 KB）与 `sudovda.cat` 实际为 **SudoMaker 自签代码签名证书**（`CN=sudovda@su.mk`，`2025-07-13 ~ 2030-07-13`），并非微软签名；它之所以能在开启 Secure Boot 的 Win11 上免测试模式加载，是因为它属于 **UMDF 2.25 (`IddCx0102`)**（内核层 `WUDFRd.sys` 为微软收件箱签名），安装时将 `sudovda.cer` 导入 `LocalMachine\Root` + `TrustedPublisher` 即可生效。
   - **硬约束**：`SudoVDA.dll / .inf / .cat` 必须**逐字节原样打包**，改动 `.inf` 哪怕一个字节都会破坏 `.cat` 签名；且 `SudoVDA.dll` 为闭源二进制。
2. **Apollo 第二台设备权限陷阱（实查 `ClassicOldSong/Apollo` `src/nvhttp.cpp`）**：
   - Apollo 仅给**第一台**配对客户端授予 `PERM::_all`，**第 2 台及后续设备（如手机或第二台电脑）默认仅授予 `PERM::_default = view | list`（无启动权限、无键鼠触控输入！）**。
   - 因此，瞬连被控服务在完成任何新设备配对后，**必须自动调用内部接口将其权限位提升至用户确认的档位**（如完整控制或仅观看）。

### 3.2 Apollo 去壳极薄 Fork 设计（总量 < 300 行，5 个原子 Patch）
不将 Apollo C++ 源码合入 `linkpulse` 主仓，而是建立独立 GPL-3.0 Fork 仓库 `linkpulse-engine-win`（GitHub Actions `msys2/ucrt64` 自动出产物，主仓按锁定版本 + SHA-256 合成单一 `.exe` 安装包），仅维护 5 个极薄 Patch：
1. **`01-disable-tray-and-webui`**：编译 `-DSUNSHINE_ENABLE_TRAY=OFF` 彻底移除系统托盘线程与图标；移除 `cmake` 中 `web-ui` 目标与所有 HTML/静态资源路由（顺带省去 Node 构建依赖与 Web 目录体积）；删掉 `launch_ui()`、`--shortcut` 等入口。
2. **`02-programdata-and-paths`**：只读文件收拢至 `C:\Program Files\LinkPulse\core\`（`linkpulse-engine.exe`、`zlib1.dll`、33 个 DirectX HLSL 着色器、`drivers\sudovda\`）；可写配置/证书/日志收拢至 **`C:\ProgramData\LinkPulse\engine\`** 并加严 NTFS ACL（仅 `SYSTEM` + `Administrators` 可写）；默认关闭自带 `enable_discovery`（避免重复 mDNS）与 `upnp`。
3. **`03-loopback-bearer-ctrl-api`**：保留 `confighttp.cpp` 的纯 JSON 管理端点，但**只绑定 `127.0.0.1:0`（系统随机回环端口）**，删除全部用户名/密码/Cookie 逻辑，改为启动时由 `LinkPulseService` 通过环境变量注入**每进程随机 256-bit `LINKPULSE_CORE_TOKEN`** 校验 `Authorization: Bearer <token>`。
4. **`04-perm-and-minimal-apps`**：支持按瞬连统一权限模型更新客户端 `PERM` 位及会话内热切换「完整控制 / 仅观看」，预置极简仅含 `Desktop` 的 `apps.json`。
5. **`05-branding-rc-and-ci`**：替换 `windows.rc` 元数据与图标；**默认采用独立端口基址（如 `48189` → HTTP `48189` / HTTPS `48184` / RTSP `48210` / UDP `48198–48210`）**，确保与用户本机已有 Sunshine / Apollo / GFE 100% 和平共存，**绝不覆盖或强杀第三方 `ApolloService`**。

### 3.3 进程边界、SudoVDA 静默安装与极致待机优化
- **对外单一外观**：1 个安装目录、1 个开始菜单项、1 个卸载项、1 个系统托盘图标；第三方 GPL-3.0 与上游归属声明合规收录于「关于 / 开源许可」页与 `LICENSE`。
- **对内两层隔离**：
  - `LinkPulseService.exe`（Rust，Windows SCM `LocalSystem`，Session 0）：复刻经验证的 `WTSGetActiveConsoleSessionId` → `CreateProcessAsUserW` + `JobObject` 托管 `linkpulse-engine.exe`（锁屏、UAC、切换用户全支持，并提供 `SendSAS` 发送 `Ctrl+Alt+Del`）；通过严格 DACL 的 Named Pipe `\\.\pipe\LinkPulse.HostCtrl` 向普通权限 `linkpulse-desktop.exe` 提供**零 UAC 弹窗**的被控开关、设备授权管理、配对与撤权接口。
  - **SudoVDA 安装**：安装器直接调用 Win32 `Crypt32` API 导入 `sudovda.cer`（替代易被杀软误报 LOLBin 的 `certutil.exe`）并幂等调用 `nefconc.exe` 注册驱动节点；安装前检测已有节点避免重复破坏。
- **极致待机瘦身（目标总计 ~45–60 MB RAM / 0% GPU）**：
  - **关闭主窗口即销毁 WebView2**：点右上角 `×` 真正销毁 `WebviewWindow`（瞬间释放 5~7 个 `msedgewebview2.exe` 占用的 **180–320 MB RAM + GPU 显存**），由 `RunEvent::ExitRequested` 保持 Rust 托盘与核心常驻（~15 MB）；开机 `--minimized` 根本不创建 WebView2；点击托盘或二次双击（`tauri-plugin-single-instance`）250–450ms 冷重建界面且状态零丢失。
  - **两档引擎待机**：开启「允许本机被远程」时引擎常驻（~25–38 MB + `LinkPulseService` ~4 MB，合计 ~45–60 MB / 0% GPU，200ms 秒连）；**关闭「允许本机被远程」时真正停止 `linkpulse-engine.exe` 并切断活跃会话**（待机降至 ~18 MB）。

### 3.4 Windows 主控端原生 GPU 渲染窗口（`sys_windows.rs`）关键定型
- **解码器（关键避坑）**：使用极简纯解码裁剪版 **`libavcodec` (`h264/hevc/av1` + `d3d11va`，~3–5 MB，GPL-3.0 合规)**，强制 `AV_CODEC_FLAG_LOW_DELAY` + `thread_count = 1` 消灭囤帧；**严禁依赖 Windows Media Foundation HEVC/Opus MFT**（纯净 Win11 默认缺失 Store 扩展导致黑屏/静音）。
- **渲染与零拷贝**：`ID3D11Device`（开 `BGRA_SUPPORT` + `SetMultithreadProtected(TRUE)`）→ `D3D11VA` `Texture2DArray` 直绑 SRV（老核显拒绝直绑时自动回落显存内 `CopySubresourceRegion`，零 CPU 拷贝）→ `DXGI_SWAP_EFFECT_FLIP_DISCARD` + `SetMaximumFrameLatency(1)` + `ALLOW_TEARING` 无边框全屏触发 DirectFlip。
- **音频与输入**：静态 C `libopus` + **WASAPI Shared Event-Driven (`IAudioClient3`)**；办公绝对鼠标 + 游戏 `WM_INPUT` Raw Input 锁定 + 前景无锁队列 `WH_KEYBOARD_LL`（失焦自动补发 `KEY_UP` 防卡键）；**Direct2D 1.1 + DirectWrite 直接绘制深空灰 HUD 到同一 SwapChain BackBuffer**（严禁 WebView，且不破坏 DirectFlip）。

---

## 四、深度专题 2：上游 Sunshine macOS 实查评估与苹果五维降级策略

### 4.1 实查纠正：不要看 Apollo，直接看最新 `LizardByte/Sunshine`（`b140175ee1`）
- **Apollo macOS 已过时**：`ClassicOldSong/Apollo/src/platform/macos/` 仍停留在旧版 `AVFoundation + BlackHole`，**不可用**。
- **最新上游 `LizardByte/Sunshine` macOS 远超预期，但有 5 个真实暗坑**：

| 能力域 | 上游实查现状（代码依据） | 真实坑点与硬伤 |
| :--- | :--- | :--- |
| **画面采集** | `sc_capture.mm`：macOS 14.0+ 走 `ScreenCaptureKit`（自动过滤紫色隐私点、`queueDepth=8` 防死锁、Apple Silicon + macOS 15 实验性 HDR10 PQ） | ① 硬锁 `@available(macOS 14.0)`，12.3–13.x 退回旧 `AVFoundation`；② **macOS 15 Sequoia 每月复弹权限确认窗**，无人值守会中断 `SCStream` |
| **硬件编码** | `vt_encoder.mm`：直调原生 `VTCompressionSession` 零拷贝硬编 H.264/HEVC，且针对 Apple Silicon 做了**禁用 `EnableLowLatencyRateControl` + `2x` 虚拟帧率/码率提频**调优（4K 压到 ~12ms） | 全系 Mac 无硬件 AV1 编码，VideoToolbox 不支持 4:4:4（强制 4:4:4 会跌入 CPU 软编） |
| **系统音频** | `av_audio.mm`：**已不再强依赖 BlackHole！** 默认走 **Core Audio Process Tap**（免驱 + 支持 `CATapMuted` 精准静音本机或同播） | **源码 Bug**：代码检测 `14.0.0`，但 Apple 实际在 **macOS 14.2** 才引入 Process Tap，14.0–14.1 会静默无声；13.x 未接 `SCStreamOutputTypeAudio` |
| **键鼠 / 手柄** | `libvirtualhid`：`macos_backend.cpp` 键鼠走 CoreGraphics `CGEventPost`（MIT，免驱免付费） | **虚拟手柄强绑付费闭源 `VirtualHIDBroker.app` (`SAL-1.0`)，绝不可随包分发**；缺辅助功能权限时不会上报“仅观看”态 |
| **打包与合规** | 官方 DMG 39.5 MB（仅 `arm64`，`MACOSX_DEPLOYMENT_TARGET=15.0`），已于 2026-12-12 砍掉 Intel 构建 | 裁剪去 Qt6/WebUI 后单 `arm64` Helper 仍约 18–25 MB；独立子进程需严防 TCC 权限双条目漂移；**许可为 `GPL-3.0-only`**（必须作为 `.app` 内独立子进程边界分发） |

### 4.2 macOS 被控端路线收敛（Swarm + Codex 达成共识）
- **明确否决「v1 从零自研完整 Moonlight 服务端」**：Codex 测算纯自研可发布级服务端需 **30–60+ 人周**（最昂贵的是长期兼容 RTSP/RTP-FEC/AES-GCM/ENet/IDR 恢复/全端协议行为），投入产出比远不如复用成熟协议栈。
- **推荐路线：单 `.app` 内「原生外壳 (`linkpulse-host-mac`) + 裁剪无头 Sunshine 引擎 (`arm64`)」**：
  1. **外壳由主进程 100% 掌控**：负责权限预检与可视化向导、本地配对/能力上报（对齐统一 `HostControl` 契约）、锁屏/合盖探测、分层降级决策；未开启「允许此 Mac 被控」时 **0 Helper 进程、0 隐私权限弹窗**。
  2. **去壳引擎只干脏活累活**：编译 `-DSUNSHINE_ENABLE_TRAY=OFF`（砍掉 Qt6）、删掉 Web UI、**强制关闭虚拟手柄 (`gamepad_driver=none`) 避开闭源 Broker**、关闭自动弹窗与 `fork+execv` 自重启、修复 `14.2` Process Tap 版本阈值、配置收拢至 `~/Library/Application Support/io.linkpulse.desktop/host/`、同 TeamID + Hardened Runtime 打包在 `瞬连 LinkPulse.app/Contents/MacOS/` 下并完成 Apple Notarization。
  3. **虚拟屏务实取舍（吸收 Codex 忠告）**：**v1 默认坚持「物理屏直采 + `SCStream` 硬件缩放」**（零私有 API 风险、公证 100% 稳）；`CGVirtualDisplay` 私有类仅作为后续「实验性高级开关」通过运行时软反射加载并带自动熔断回退，绝不作为 v1 阻塞项。

### 4.3 苹果（macOS）五维分层降级策略（绝不黑屏、不崩溃、不劝退小白）

#### 维度 1：按系统版本降级
| 系统版本 | 画面采集 | 系统音频 | 体验承诺与兜底动作 |
| :--- | :--- | :--- | :--- |
| **macOS 15.0+ (Sequoia)** | `ScreenCaptureKit`（SDR + 可选 HDR10） | Core Audio Process Tap（免驱 + 可静音本机） | 捕获每月 SCK 复检中断 → 向主控返回 `HOST_CAPTURE_CONSENT_REQUIRED` 明确引导点击允许，绝不黑屏；妥善处理本地网络权限横幅 |
| **macOS 14.2 – 14.x (Sonoma)** | `ScreenCaptureKit`（SDR） | Core Audio Process Tap（免驱 + 可静音本机） | **推荐黄金基线**：全功能免驱、无月度复弹骚扰 |
| **macOS 14.0 – 14.1** | `ScreenCaptureKit`（SDR） | 自动检测 BlackHole，无则**降级纯画面** + 引导升级 14.2+ | 主动绕开上游 14.0 误判 Tap 导致的静默无声暗坑 |
| **macOS 12.3 – 13.x** | `AVFoundation` / 1080p60 封顶 | 检测 BlackHole，无则降级纯画面 | 自动关闭高刷/HDR，优先保 1080p 30~60fps 办公流畅 |
| **macOS < 12.3** | **关闭被控，优雅降级为「仅主控模式」** | 仅主控播放正常 | 设置页温和提示“当前系统仅支持控制其他电脑，升级至 macOS 14.2+ 可开启被控” |

#### 维度 2：按硬件能力降级（Apple Silicon vs Intel）
- **Apple Silicon (M1–M4)**：默认原生 VideoToolbox **HEVC 4:2:0**（沿用 2x 提频抗慢路径调优）；主控请求 **AV1** → 静默降级 HEVC；请求 **4:4:4** → 静默降级 HEVC 4:2:0 高码率 + HUD 轻提示（绝不跌入 CPU 软编）。基础款默认推荐 2K 60fps，Pro/Max/Ultra 支持 4K 60–120fps。
- **Intel Mac (`x86_64`)**：v1 优先提供**全功能原生主控端**（Metal + VideoToolbox）；如后续开放 Intel 被控，按 `VT HEVC 8-bit → VT H.264 High (关 LTR) → x264 ultrafast 1080p/720p 30fps` 三级自动探针降级。

#### 维度 3：按显示 / 合盖 / 锁屏状态降级
- **物理屏直采（L1 默认）**：默认不改物理屏分辨率，直接硬件缩放至主控比例，避免打乱 Mac 桌面窗口排布；
- **合盖 / Mac mini 无显示器（L2）**：建连前调用 `IOPMAssertionDeclareUserActivity` 唤醒休眠屏并持防熄屏锁；若 `CGGetActiveDisplayList` 为空，返回 `HOST_NO_ACTIVE_DISPLAY` 友好卡片（插电开盖 / 外接 HDMI 欺骗器 / 实验性虚拟屏），绝不死等；
- **锁屏状态（L3）**：通过 `CGSessionCopyCurrentDictionary` 检测 `CGSSessionScreenIsLocked`，直接向主控提示 `HOST_SCREEN_LOCKED`（「目标 Mac 已锁屏，请先在 Mac 上解锁」）。

#### 维度 4：按音频能力降级（**铁律：音频失败永不阻断视频流**）
`A1 Core Audio Process Tap (14.2+)` → `A2 SCStreamOutputTypeAudio (13.0–14.1 后续补齐)` → `A3 已装 BlackHole/Soundflower` → **`A4 纯画面保活`**：视频照常秒开，主控 HUD 顶部显示可关闭小胶囊「声音未开启 · 查看修复」。

#### 维度 5：按系统隐私权限降级（小白防卡死状态机）
- **主控模式 0 权限打扰**：新用户安装 `瞬连.app` 去控制 Windows 电脑，**完全不弹录屏或辅助功能弹窗**；仅在开启「允许此 Mac 被控」时按需引导。
- **P0 全授权**：完整画面 + 声音 + 键鼠控制。
- **P1 有录屏、缺辅助功能 (`CGPreflightPostEventAccess == false`)**：**自动降级为「仅观看模式」**（引擎设 `keyboard=disabled, mouse=disabled`），画面秒开 + 主控蓝色横幅提示；被控 Mac 弹一键跳转引导，后台每 1.5s 轮询授权，授权后**无缝热升级为完整控制**。
- **P2 缺录屏权限**：进入三步白话可视化向导（说明 → 直达系统设置 → 一键「退出并重开」，内置“签名更新后先删后加”排障提示）；主控端展示友好等待态并在恢复后自动重连。

---

## 五、深度专题 3：小白化局域网免账号体验、统一协议边界与移动端纯主控

### 5.1 局域网免服务器 / 免账号流程（同时 100% 保留 Phase 1 账号资产）
将现有 `LinkPulseEngine` 拆为 **4 个正交插件层**（留在 `linkpulse-core` 内，不新增碎片 crate）：
1. **`DeviceIdentity` & `TrustStore`（独立于账号的信任锚点）**：信任永远绑定设备级 X.509 公钥指纹（`spki-sha256`），存进 Windows DPAPI / macOS Keychain / iOS Keychain / Android EncryptedSharedPreferences。**彻底修复当前 `danger_accept_invalid_certs(true)` 不校验证书的 P0 安全漏洞！**
2. **`DeviceDirectory`（三源合并，不再以 Control Server 为唯一主表）**：
   - `LocalTrustedStore`（常驻：持久化已配对设备、MAC 地址、离线一键 WOL 与偏好）；
   - `LanDiscoverySource`（常驻：扩展 mDNS `_linkpulse._udp.local.` TXT 字段含 `role / https_port / ctrl_port / cert_fp / codecs / vdisp` + UDP `255.255.255.255` 广播兜底）；
   - `AccountDirectorySource`（**可选模块**：默认关闭，不登录、断网、无 Control Server 时 100% 正常运行；未来开启账号后自动并入跨网设备同步、云端在线态与远程 WOL）。
3. **`PairingBroker`（三轨配对，严守安全底线：mDNS 只发现、绝不免确认授控）**：
   - **轨道 A（桌面↔桌面默认首选，类 AirDrop 一键确认）**：点击连接 → 双方基于 `SHA-256(client_spki || host_spki || nonce)` 展示 6 位核验码 → 被控弹瞬连原生卡片 `[允许控制]` / `[仅观看]` / `[拒绝]` → 允许后由统一 `HostControl` 契约内部驱动配对（Windows 调去壳引擎回环 `/api/pin` + 自动提权 `PERM`；macOS 调去壳引擎回环 `/api/pin`）→ **3 秒内起流，下次点一下 1 秒免弹窗秒连**；
   - **轨道 B（手机主控 & 无人值守首选）**：被控展示 180s 有效二维码 / 6 位信任码（含 `spki` 防局域网 MITM），手机扫一下直接完成配对并自动提权；
   - **轨道 C（后续叠加账号自动启用）**：同账号跨网自动免密背书，但设备控制授权仍受本地 `TrustStore` 与被控撤权控制。

### 5.2 Moonlight 协议 + 吸纳 Apollo 能力的清晰边界
- **只吸收跨平台高价值语义，屏蔽 Apollo 私有包袱**：
  - **必吸纳（P0–P1）**：按设备独立记忆的动态虚拟屏与分辨率/刷新率/`scaleFactor`、**被控端内核级强制执行的瞬连自有权限语义**（`VIEW / INPUT_KEYBOARD / INPUT_MOUSE / AUDIO / CLIPBOARD / VIRTUAL_DISPLAY / POWER_CONTROL`，映射到 Apollo 对应位或 macOS 引擎开关，避免把 Apollo 原始位掩码当协议契约）、真实硬件能力探测协商（**不再按 OS 硬编码 4K/120Hz/AV1/4:4:4**）、按需文本剪贴板（`/actions/clipboard?type=text`）。
  - **明确不碰**：Apollo 应用库/游戏列表、任意 Prep-Cmd 脚本执行、配置文件内部格式透传。

### 5.3 未来外网 P2P 现在必须预留的 5 个架构钩子
实查内嵌 `third_party/moonlight-common-c` 源码（`Connection.c` / `RtspConnection.c`）证实：`LiStartConnection` 会**自行创建多路 TCP (`47984/47989/48010`) + UDP (`47998/47999/48000`) Socket**，无法直接把裸 ICE Socket 塞进去。因此现在只需做好 **5 个轻量钩子**（v1 仅实现 LAN，不提前写复杂穿透）：
1. **地址与设备身份解耦**：`TrustStore` 锚定 `peer_id + spki-sha256`，IP/端口仅是动态候选；
2. **`TransportLayer` 升级为 `PreparedRoute` + RAII `RouteLease`**：返回完整 `dial_host` + 全套端口映射 + `is_remote` + `mtu` + 隧道生命周期句柄（调用方不再自行 `extract_host_ip` 拼端口）；
3. **发现 / 信令 / 媒体解耦**：mDNS 管局域网发现，未来 Control Server 管外网候选交换，媒体走直连或中继；
4. **路径驱动串流参数**：由真实传输路径（而非私网 IP 段猜测）决定 `STREAM_CFG_LOCAL` vs `REMOTE`、包长（LAN `1392` / 隧道 `1024` 防分片丢包）与码率上限；
5. **v2 穿透选型方向**：优先验证 **用户态无 TUN 本地回环转发（如 EasyTier `--no-tun` 或 `iroh` QUIC Datagram + DERP 中继）**，避开 iOS/Android 抢占系统 VPN 权限的痛点，让 `moonlight-common-c` 零大改即可复用。

### 5.4 移动端（iOS / Android）纯主控蓝图
- **角色彻底隔离**：`EngineConfig { role: DeviceRole::ControllerOnly }` —— 仅浏览不广播 mDNS，不启任何监听端口。
- **混合桥接（性能红线）**：
  - **控制面走 UniFFI**（`crates/linkpulse-ffi`）：设备发现、配对、剪贴板、1Hz 遥测、会话启停；
  - **音视频与 120Hz 触控热路径走零拷贝 `extern "C"` / NDK JNI**：彻底避开 UniFFI `RustBuffer` 拷贝与 GC/ARC 抖动。
- **双端零拷贝渲染与平台要点**：
  - **iOS / iPadOS**：SwiftUI + `VideoToolbox` → `CVMetalTextureCache` → `CAMetalLayer`（复用 `macos_player.m` 着色器）+ `AudioToolbox` 5ms + **苹果原生 `NWBrowser`**（免申请 Multicast Entitlement 即可上架）；支持灵动岛/刘海安全区自适应分辨率 + `scaleFactor`、`GCKeyboard`/`GCMouse` 外接键鼠；
  - **Android**：Compose + NDK `AMediaCodec` (`KEY_LOW_LATENCY=1`) 直绑 **`SurfaceView`**（**严禁 `TextureView`**，少 1 帧拷贝）+ **`Oboe` (AAudio LowLatency)** + `NsdManager` + `requestPointerCapture` 外接键鼠；
  - **输入扩展**：补齐 `crates/linkpulse-stream/src/ffi.rs` 对 `LiSendTouchEvent`、`LiSendPenEvent`、`LiSendUtf8TextEvent`（系统中文输入法直传）、`LiSendController*` 的绑定。

---

## 六、Codex 二审揪出的现有代码 P0/P1 必修清单

在进入下一阶段开发前，以下仓库现有真实缺陷建议优先一并修掉：
1. **P0 安全 — 未校验证书指纹**：`apollo_http.rs:274` / `streaming.rs:174` 配对后丢弃 `server_cert_pem` 且持续 `danger_accept_invalid_certs(true)`；
2. **P0 安全 — 关闭「允许本机被远程」未真正停服/断连**：`lib.rs:138` 仅改标志位，未停止被控引擎或踢掉活跃会话；
3. **P0 密钥明文落盘**：`config.rs:105`（JSON 存密码）与 `identity.rs:317`（明文 PEM 私钥）应迁至 Windows DPAPI / macOS Keychain（去壳后无密码，仅保护客户端私钥）；
4. **P1 句柄泄漏**：`win_host.rs:357` 用临时 `ApolloSupervisor` 拉起进程后丢弃，另建新实例导致子进程句柄失控；
5. **P1 防火墙缺口**：`scripts/windows/installer.nsi:194` 自建 TCP 规则遗漏 RTSP `TCP 48010`（去壳后无原版 Apollo 规则兜底会断连）；
6. **P1 遥测与能力失真**：`streaming.rs:438` 在无帧/断流时用 `1ms` 和目标帧率伪造 HUD 读数；`network.rs:166` 按 OS 硬编码 4K/120Hz/AV1/虚拟屏而非真实探测。

---

## 七、最务实的四阶段落地路线图（与「明确暂缓清单」）

| 阶段 | 核心目标 | 关键交付与验收标尺 |
| :--- | :--- | :--- |
| **Stage 1：LAN-First 免账号闭环 + P0 安全修复** | **先做到“拔掉外网网线也能小白秒连”** | 取消强登录墙；`DeviceDirectory` 三源合并；局域网一键确认 (SAS) + 扫码配对 + 证书固定；修复关闭被控停服、第 2 台设备 `PERM` 提权、真实 HUD 遥测；Mac↔Win 100 次连断成功率 ≥99%、2 小时无漂移 |
| **Stage 2：Windows 彻底去壳 + 原生 D3D11 主控** | **交付真正“零 Apollo 痕迹”的 Windows 双向一体化应用** | `linkpulse-engine-win` 极薄 Fork + Rust `LinkPulseService.exe` + 独立端口基址 + 静默 SudoVDA；关闭窗口即销毁 WebView2（待机 ~45–60 MB / 0% GPU）+ 单实例唤醒；落地 `sys_windows.rs`（`libavcodec` D3D11VA + Direct2D HUD + `libopus`/WASAPI），Windows 也可控别人 |
| **Stage 3：移动端纯主控 MVP + macOS 被控与五维降级** | **全四端局域网闭环** | 优先落地 **iOS / Android 纯主控**（高个人日常价值）+ 同步交付 **macOS 单 `.app` 去壳 Sunshine 被控（arm64 14.2+）+ 五维分层降级与权限向导** |
| **Stage 4：可选账号同步 + 外网 P2P 穿透** | **从局域网平滑升级为跨网远控** | 顶栏可选登录挂载既有 `server/`；`PreparedRoute` 挂载用户态 P2P 隧道 + 中继兜底，实现「LAN 优先 → P2P 直连 → 中继兜底」无感切换 |

> [!CAUTION]
> **现阶段明确不要做（防范围膨胀拖垮主线）**：
> - ❌ 不要从零重写完整 Moonlight 服务端协议栈（Win/Mac 均复用上游成熟媒体与协议主干）；
> - ❌ 不要现在自研 Windows 虚拟显示器驱动或把 macOS 私有 `CGVirtualDisplay` 做成 v1 必选项；
> - ❌ 不要现在同时攻坚 4K 144Hz + HDR + 4:4:4 全部变量（先稳 1080p/2K/4K 60–120Hz 4:2:0 主链路）；
> - ❌ 不要做手机端被控、游戏应用库/远程脚本、多路并发主控会话。

---

## 八、待你拍板的 4 个关键决策

请确认以下选项，确认后即可直接更新基线文档并启动 Stage 1 编码：

1. **局域网免账号策略**：是否同意 **Stage 1 优先把「免部署 Control Server、免登录账号、局域网自动发现 + 首次弹窗确认/扫码」做成默认体验**，把现有账号/Control Server 保留为右上角可选登录增强？
2. **开发先后顺序**：接下来你是想 **先做 Stage 1（免账号 LAN 体验 + 安全/真机稳定性闭环）**，还是 **先做 Stage 2（立刻把 Windows 上的 Apollo 外壳彻底剥掉换成 `LinkPulseService` + 托盘销毁 WebView2 省内存）**，或者两者并行推进？
3. **macOS 被控起步边界**：是否同意 **v1 macOS 被控聚焦 Apple Silicon + macOS 14.2+（原生外壳 + 去壳 Sunshine，物理屏直采免私有 API + 五维降级）**，Intel Mac 与 macOS <14.2 优雅降级，不把私有虚拟屏和自研协议栈卡在首期？
4. **独立 Windows 引擎仓库**：去壳改造 Apollo（<300 行补丁）是否同意在你的 GitHub 账号下建一个独立的 GPL-3.0 引擎构建仓库（如 `fireworks-chen/linkpulse-engine-win`）由 GitHub Actions 自动产出无壳引擎，供 `linkpulse` 主仓合成单一 `.exe`？
