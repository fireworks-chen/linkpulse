# 轨道 B 独立实施方案：Windows 去壳引擎、系统服务与原生 D3D11 主控（Plan 02）

- **所属分支 / 仓库**：
  - **B1（独立外部引擎仓，今天即刻可并行）**：新建 `fireworks-chen/linkpulse-engine-win`（基于 `ClassicOldSong/Apollo` `v0.4.6` tag，GPL-3.0）
  - **B2 + B3（主仓 Windows 分支）**：`feat/track-b-windows`（在 Windows 11 真机 / 独立 Worktree 运行，与轨道 A / C **零文件冲突**）
- **核心使命**：彻底消除本机所有 Apollo 痕迹（无 47990 Web UI、无 Apollo 托盘/快捷方式/卸载项）；落地 Rust `LinkPulseService.exe`（Session 0 锁屏/UAC/`SendSAS` + Named Pipe）；彻底修掉关开关假关闭、句柄泄漏、第 2 台设备权限陷阱与 RTSP 防火墙缺口；落地原生 Win32 + D3D11 + `libavcodec` D3D11VA 主控渲染窗口。

---

## 一、独占文件边界（严禁越界，零合并冲突）

| 归属 | 精确路径 | 严禁修改区域 |
| :--- | :--- | :--- |
| **B1 独占（外部仓）** | `fireworks-chen/linkpulse-engine-win/**` | 不碰 `linkpulse` 主仓 |
| **B2 独占（主仓）** | `crates/linkpulse-host-win/**`（新增 `src/bin/linkpulse-service.rs`、`src/pipe_ipc.rs`、`src/engine_proc.rs`、`src/dpapi.rs`、`src/sudovda.rs`、`src/host_control.rs`）<br>`apps/desktop/src-tauri/src/win_host.rs`<br>`scripts/windows/**`<br>`.github/workflows/build-windows-*.yml` | **严禁修改**：`crates/linkpulse-proto/**`、`crates/linkpulse-core/**`、`crates/linkpulse-stream/**`、`crates/linkpulse-host-mac/**`、`apps/desktop/src/**`、`apps/desktop/src-tauri/{Cargo.toml,tauri.conf.json,src/{lib,host_bridge,streaming,tray_lifecycle,mac_host}.rs}`、`crates/linkpulse-player-native/src/{lib,sys_macos}.rs`、`native/macos_player.*` |
| **B3 独占（主仓）** | `crates/linkpulse-player-native/build_windows.rs`<br>`crates/linkpulse-player-native/src/sys_windows/**`（`mod.rs`, `window.rs`, `d3d11.rs`, `decoder_d3d11va.rs`, `audio_wasapi.rs`, `input_raw.rs`, `hud_d2d.rs`）<br>`crates/linkpulse-player-native/shaders/*.hlsl` | 同上（关闭窗口销毁 WebView2 与单实例唤醒统一由轨道 A 的 `tray_lifecycle.rs` 承载，B2 绝不触碰 `lib.rs`） |

---

## 二、子模块 B1：独立去壳引擎仓 `linkpulse-engine-win`（5 个原子 Patch，<300 行）

基于 `ClassicOldSong/Apollo` `v0.4.6` tag，严格保留 5 个原子 Commit（方便未来跟随上游 `git rebase`）：
1. **`01-disable-tray-and-webui`**：`cmake/targets/common.cmake` 移除 `web-ui` 与 `npm` 依赖；锁定 `-DSUNSHINE_ENABLE_TRAY=OFF`；删除 `launch_ui()`、`--shortcut` / `--shortcut-admin` 与默认 `Bubbles` `server_cmd`。
2. **`02-programdata-paths-and-ports`**：`src/platform/windows/misc.cpp` 的 `platf::appdata()` 优先读 `LINKPULSE_ENGINE_DATA_DIR`，否则落入 `FOLDERID_ProgramData\LinkPulse\engine`；默认基准端口改为 **`48189`**（HTTPS `48184` / HTTP `48189` / Video UDP `48198` / Control UDP `48199` / Audio UDP `48200` / RTSP TCP `48210`）；默认 `enable_discovery = false`、`upnp = false`；预置极简仅含 `Desktop` 的 `apps.json`。
3. **`03-loopback-ephemeral-bearer-api`**：改造 `src/confighttp.cpp`，删除全部 HTML/静态路由与用户名/密码/Cookie 逻辑；强制绑定 `127.0.0.1:0` 临时端口并校验启动环境变量 `LINKPULSE_CORE_TOKEN`（256-bit 随机十六进制串）对应的 `Authorization: Bearer <token>`（未设即退）；绑定后向 `stdout` 打印并 `fflush` 统一握手行：
   `LINKPULSE_CORE_READY {"port":<u16>,"pid":<u32>,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64hex>"}`
   保留纯 JSON 管理路由：`/api/status`、`/api/pin`、`/api/otp`、`/api/clients/*`、`/api/config`、`/api/apps/close`、`/api/reset-display-device-persistence`、`/api/quit`。
4. **`04-status-probe-and-idle-trim`**：实现 `GET /api/status` 返回真实硬件能力（`vdisplay_ready`、`encoders:{h264,hevc,hevc_10bit,av1,yuv444}`、`gpu_adapter`、`active_sessions`、`http_port/https_port/rtsp_port`）；保留 Apollo 原生 `PERM`、`request_otp`、`/actions/clipboard` 与 per-client SudoVDA UUID；所有会话归零 30s 后调用 `SetProcessWorkingSetSizeEx(-1, -1)` 压低待机内存。
5. **`05-branding-rc-and-ci`**：替换 `windows.rc` 为 LinkPulse 图标与元信息（保留 GPL-3.0 版权与上游声明）；输出 `linkpulse-engine.exe`；编写 `.github/workflows/build-engine-win.yml`（`windows-latest` + `msys2/setup-msys2@v2` `ucrt64` + Ninja），打包 `linkpulse-engine.exe`、`zlib1.dll`、`assets/shaders/directx/`、**逐字节原样未改的 SudoVDA 5 文件**、`LICENSE` 与 `SHA256SUMS.txt` 为 `linkpulse-engine-win-x64.zip`。

---

## 三、子模块 B2：`LinkPulseService` + Named Pipe + SudoVDA + 安装器

1. **`LinkPulseService.exe`（`crates/linkpulse-host-win/src/bin/linkpulse-service.rs`）**：
   - 使用 `windows-service` + `windows` crate 实现标准 `SERVICE_WIN32_OWN_PROCESS`（服务名 `LinkPulseService`，`LocalSystem`，`AUTO_START`）；
   - Session 0 跨会话托管（`src/engine_proc.rs`）：`WTSGetActiveConsoleSessionId` → `DuplicateTokenEx(LocalSystem)` → `SetTokenInformation(TokenSessionId)` → `CreateProcessAsUserW` 拉起 `C:\Program Files\LinkPulse\core\linkpulse-engine.exe` + `JobObject(KILL_ON_JOB_CLOSE | BREAKAWAY_OK)` + 监听 `WTS_CONSOLE_CONNECT` 在用户切换/注销重登时自动重建；
   - 每次拉起随机生成 256-bit `LINKPULSE_CORE_TOKEN` 注入私有环境块（不落盘），读取 `LINKPULSE_CORE_READY` 获取临时回环口与 `host_spki_sha256`；日志写入 `C:\ProgramData\LinkPulse\logs\engine.log`（轮转）；
   - 严格 DACL Named Pipe `\\.\pipe\LinkPulse.HostCtrl`（`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`，仅 `SYSTEM` + 管理员 + 本机交互用户可连，拒绝网络与匿名），严格实现 `HOST_CONTRACT_VERSION = 1` 的 12 个 JSON-RPC 2.0 `host.*` 方法：
     - `host.set_allow_remote(false)` **必先踢断活跃会话并真正停止 `linkpulse-engine.exe`**；
     - `host.issue_otp` / `host.submit_pin` 后支持 `host.clients.update_permission` 写入精确 Apollo `crypto::PERM` 位（修复第 2 台设备权限陷阱）；
     - `host.input.send_sas` 调用 `sas.dll::SendSAS(FALSE)` 注入 `Ctrl+Alt+Del`。
2. **`crates/linkpulse-host-win/src/dpapi.rs` & `apps/desktop/src-tauri/src/win_host.rs`**：
   - 封装 Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`) 实现轨道 A 的 `SecretVault` trait；
   - 重构 `win_host.rs` 导出 `create_host_controller(data_dir, app_handle) -> Arc<dyn HostControlContract>`，作为轻量异步 Named Pipe 客户端直连 `\\.\pipe\LinkPulse.HostCtrl`（彻底根除旧版双 Supervisor 覆盖导致的子进程句柄泄漏，消灭 47990 凭据输入）。
3. **重做 `scripts/windows/installer.nsi` 与 `.github/workflows/build-windows-allinone.yml`**：
   - 删除 `Apollo-0.4.6.exe /S`；按锁定版本与 SHA-256 拉取 B1 产出的 `linkpulse-engine-win-x64.zip`，释放到 `$INSTDIR\core\`；
   - **原样 SudoVDA 静默注册**（**严禁修改 `SudoVDA.inf/SudoVDA.dll/sudovda.cat` 任何字节**）：幂等检测 `root\sudomaker\sudovda`；证书用 Win32 `Crypt32` API 导入 `LocalMachine\Root` 与 `TrustedPublisher`（避开 `certutil.exe` LOLBin 误报）；静默调用 `nefconc.exe` 注册驱动；
   - 创建 `C:\ProgramData\LinkPulse\{engine,logs}` 并用 `icacls` 锁定 ACL（`SYSTEM` + `Administrators` 可写）；注册并启动 `LinkPulseService`（**绝不删除或修改已有 `ApolloService` / `sunshinesvc`**）；写注册表 `SoftwareSASGeneration = 1`；
   - **补齐完整防火墙规则（Private/Domain）**：
     - TCP：**`48184, 48189, 48191, 48210`**（正式补齐 RTSP TCP `48210` 与 LAN 配对口 `48191`）；
     - UDP：**`48198-48200, 48210, 5353`**。

---

## 四、子模块 B3：Windows 原生 GPU 渲染窗口（`crates/linkpulse-player-native/src/sys_windows/`）

严格实现 `NativePlayerWindow`（复用 `annexb.rs` / `geometry.rs`，对外行为与 `sys_macos.rs` 1:1 一致）：
- **`window.rs`**：独立 Win32 UI 线程 + `PER_MONITOR_AWARE_V2` DPI + Borderless Fullscreen（防切屏黑屏且稳触 DirectFlip）；
- **`decoder_d3d11va.rs`**：极简纯解码裁剪版 **`libavcodec + libavutil`（仅启用 `h264/hevc/av1` + `d3d11va`，~4 MB，免微软商店 HEVC/AV1 付费扩展，GPL-3.0 合规）**，强制 `AV_CODEC_FLAG_LOW_DELAY` + `thread_count = 1` 消灭囤帧，支持 NV12 / P010 / AV1，无硬解降级软解；
- **`d3d11.rs` + `shaders/*.hlsl`**：`ID3D11Device`（`BGRA_SUPPORT` + `ID3D10Multithread::SetMultithreadProtected(TRUE)`）→ `Texture2DArray` SRV 直绑（老旧核显拒绝时显存内 `CopySubresourceRegion` 兜底，零 CPU 拷贝）→ `DXGI_SWAP_EFFECT_FLIP_DISCARD` + `BufferCount = 2` + `SetMaximumFrameLatency(1)` + `ALLOW_TEARING`；捕获 `DEVICE_REMOVED/RESET` 重建返 `DR_NEED_IDR`；提供原子 `rendered_frame_count()`；
- **`input_raw.rs`**：办公绝对坐标（黑边与 DPI 补偿）+ 锁定模式 `WM_INPUT` Raw Input + `ClipCursor`；前景非观看模式挂 `WH_KEYBOARD_LL`（回调仅推无锁队列防超时摘钩，`WM_KILLFOCUS` 补发全部 `KEY_UP` 防卡键，`Ctrl+Alt+Shift+Q` 脱困）；
- **`audio_wasapi.rs`**：静态纯 C **`libopus`**（不依赖缺失风险高的 Windows Opus MFT）+ **WASAPI Shared Event-Driven (`IAudioClient3`)** + 15–25ms Ring Buffer + 丢包 PLC + `IMMNotificationClient` 自动热切换耳机/扬声器；
- **`hud_d2d.rs`**：**Direct2D 1.1 + DirectWrite 直接绘制在同一 D3D11 SwapChain BackBuffer 上**（绝不叠 `WS_EX_LAYERED` 浮窗破 DirectFlip；0 FPS 静态桌面由 `WM_TIMER` 60Hz 保活；支持 `ToggleViewOnly` / `SendCtrlAltDel` / 静音 / 虚拟屏 / 断开）。

---

## 五、可直接复制的 Windows 编码 Agent 启动 Prompt

### Prompt B1（独立引擎仓 Agent — 创建并构建 `linkpulse-engine-win`）
```text
你是 LinkPulse Windows 串流内核工程师（轨道 B1）。你的唯一目标是基于上游 ClassicOldSong/Apollo v0.4.6 tag 构建一个极薄、完全去壳的独立 GPL-3.0 仓库 `linkpulse-engine-win`，绝对不要修改 LinkPulse 主仓库代码。

必须严格完成以下 5 个原子 Commit 与 CI：
1. [01-disable-tray-and-webui] 强制禁用 SUNSHINE_TRAY（移除系统托盘），从 CMake 移除 web-ui 目标和 npm 依赖，删除 launch_ui()、--shortcut/--shortcut-admin 与默认 Bubbles server_cmd。
2. [02-programdata-paths-and-ports] 修改 src/platform/windows/misc.cpp 的 platf::appdata() 优先读 LINKPULSE_ENGINE_DATA_DIR，否则落入 FOLDERID_ProgramData\LinkPulse\engine；默认基准端口改为 48189（HTTP 48189 / HTTPS 48184 / RTSP TCP 48210 / UDP 48198-48200），默认关闭 enable_discovery 与 upnp，预置仅含 Desktop/Virtual Display 的极简 apps.json。
3. [03-loopback-ephemeral-bearer-api] 改造 src/confighttp.cpp：删除全部 HTML/静态资源路由与用户名/密码/Cookie 逻辑；仅绑定 127.0.0.1:0 临时端口；强制校验环境变量 LINKPULSE_CORE_TOKEN 对应的 Authorization: Bearer <token>（未设置环境变量则退出）；绑定成功后向 stdout 打印并 flush 单行 `LINKPULSE_CORE_READY {"port":<u16>,"pid":<u32>,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64hex>"}`；保留 JSON 控制接口（/api/pin, /api/otp, /api/clients/*, /api/config, /api/apps/close, /api/reset-display-device-persistence, /api/quit）。
4. [04-status-probe-and-idle-trim] 新增 GET /api/status 返回真实编码器/GPU/SudoVDA/活跃会话 JSON；所有会话归零 30s 后执行 SetProcessWorkingSetSizeEx(-1, -1) 裁剪空闲工作集。保留 Apollo 原生 PERM 权限位、request_otp、/actions/clipboard 与 per-client SudoVDA UUID。
5. [05-branding-rc-and-ci] 更新 windows.rc 为 LinkPulse 元数据（保留 GPL-3.0 与上游声明），可执行文件改名为 linkpulse-engine.exe；编写 .github/workflows/build-engine-win.yml（windows-latest + MSYS2 ucrt64 + Ninja），将 linkpulse-engine.exe、zlib1.dll、assets/shaders/directx/、逐字节原样未改的 SudoVDA 5 文件（严禁改 SudoVDA.inf！）、LICENSE 和 SHA256SUMS.txt 打包发布为 linkpulse-engine-win-x64.zip。

完成后给出 5 个 Commit 清单、CI 实编日志和本地 smoke test 输出（证明无托盘、无 47990、错误 Token 401、正确 Token /api/status 200）。
```

### Prompt B2+B3（主仓 Windows 工程师 Agent — `LinkPulseService` + 安装器 + 原生 D3D11 窗口）
```text
你是 LinkPulse Windows 架构与核心研发工程师（轨道 B2 + B3），工作目录为 c:\Users\49292\Documents\github\linkpulse（请切独立分支 feat/track-b-windows，建议在轨道 A Wave 0 合入 main 后切出，或先用同名镜像 Trait 独立跑通单测）。
请先阅读 docs/architecture.md、plan_00_parallel_orchestration_and_contracts.md 与 plan_02_track_b_windows_standalone.md。

【严禁逾越的红线与文件所有权】
- 严禁修改轨道 A / C 独占文件：crates/linkpulse-proto/**、crates/linkpulse-core/**、crates/linkpulse-stream/**、crates/linkpulse-host-mac/**、apps/desktop/src/**、apps/desktop/src-tauri/{Cargo.toml,tauri.conf.json,src/{lib,host_bridge,streaming,tray_lifecycle,mac_host}.rs}、crates/linkpulse-player-native/{build.rs,build_macos.rs,src/{lib,sys_macos}.rs,native/macos_player.*}。
- 你的独占写入范围：crates/linkpulse-host-win/**、apps/desktop/src-tauri/src/win_host.rs、crates/linkpulse-player-native/{build_windows.rs,src/sys_windows/**,shaders/**}、scripts/windows/**、.github/workflows/build-windows-*.yml。
- 架构红线：GPL-3.0-or-later；严禁在 WebView 播放远程视频流；对外零 Apollo/Sunshine 界面/托盘/快捷方式/卸载项；严禁修改 SudoVDA.inf/SudoVDA.dll/sudovda.cat 任何字节。

【任务一：B2 — LinkPulseService + Named Pipe + SudoVDA + 安装器】
1. 在 crates/linkpulse-host-win 新增 LinkPulseService.exe（Session 0 LocalSystem）：以 WTSGetActiveConsoleSessionId + DuplicateTokenEx(TokenSessionId) + JobObject(KILL_ON_JOB_CLOSE|BREAKAWAY_OK) 托管 linkpulse-engine.exe，监听 WTS_CONSOLE_CONNECT 自动重建；注入每启动随机 256-bit LINKPULSE_CORE_TOKEN 并解析 LINKPULSE_CORE_READY 获取动态端口与 spki_sha256；通过严格 DACL（D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)）暴露 \\.\pipe\LinkPulse.HostCtrl JSON-RPC 2.0，严格实现 HOST_CONTRACT_VERSION = 1 的全部 host.* 方法。
2. 关键行为：host.set_allow_remote(false) 必须先断开全部活跃会话再真正停止 linkpulse-engine.exe；host.clients.update_permission 必须正确写入 Apollo crypto::PERM 位修复第 2 台设备权限陷阱；host.input.send_sas 调用 sas.dll::SendSAS(FALSE)；新增 dpapi.rs 实现 SecretVault 消灭明文凭据。
3. 重构 apps/desktop/src-tauri/src/win_host.rs 导出 create_host_controller(data_dir, app_handle) -> Arc<dyn HostControlContract>，作为纯 Named Pipe 客户端直连 LinkPulseService（彻底修复旧版子进程句柄泄漏）。
4. 重做 scripts/windows/installer.nsi 与 .github/workflows/build-windows-allinone.yml：移除 Apollo-0.4.6.exe /S；拉取 B1 产出的去壳引擎与原样 SudoVDA（用 Crypt32 API 静默导入证书 + 幂等注册驱动）；安装 LinkPulseService（绝不删改已有 ApolloService/sunshinesvc）；写 SoftwareSASGeneration=1；防火墙规则放行 TCP 48184,48189,48191,48210 与 UDP 48198-48200,48210,5353。

【任务二：B3 — Windows 原生 GPU 渲染窗口（src/sys_windows/）】
1. 在 crates/linkpulse-player-native/src/sys_windows/ 完整实现 NativePlayerWindow（复用 annexb.rs / geometry.rs，支持 rendered_frame_count() / ToggleViewOnly / SendCtrlAltDel / Av1）：
   - Win32 独立 UI 线程 + Per-Monitor DPI V2 + Borderless Fullscreen；
   - 极简纯解码 libavcodec D3D11VA 硬解（AV_PIX_FMT_D3D11, AV_CODEC_FLAG_LOW_DELAY, thread_count=1，免微软商店 HEVC/AV1 扩展，支持 NV12/P010/AV1，无硬解降级软解）；
   - D3D11 零拷贝渲染（BGRA_SUPPORT + ID3D10Multithread::SetMultithreadProtected(TRUE) + Texture2DArray SRV 直绑 / 老核显 VRAM CopySubresourceRegion 兜底 + FLIP_DISCARD + SetMaximumFrameLatency(1) + ALLOW_TEARING + 设备丢失重建返 DR_NEED_IDR）；
   - 绝对鼠标 + Raw Input 相对锁定 + WH_KEYBOARD_LL 无锁队列（WM_KILLFOCUS 补发 KEY_UP 防卡键 + Ctrl+Alt+Shift+Q 脱困）；
   - 静态 libopus + WASAPI IAudioClient3 事件驱动低延迟播放 + 15-25ms Ring Buffer + IMMNotificationClient 热切换；
   - Direct2D 1.1 + DirectWrite 同 SwapChain 绘制深空灰悬浮 HUD（绝不破 DirectFlip，0 FPS 时 WM_TIMER 保活）。
2. 为 B2（MockCoreLoopbackServer + Named Pipe 集成测试 + DPAPI）与 B3（D3D11/HLSL/Opus/解码探针测试）补齐完整单测，运行 cargo test -p linkpulse-host-win -p linkpulse-player-native 全绿后汇报。
```
