# 瞬连（LinkPulse）Phase 2 完工与 Windows 11 真机开发交接文档

> 本文件归档于仓库内，供 **Windows 11 真机**克隆仓库后直接无缝接手实机联调与后续开发。请新会话先阅读本文档及 `docs/architecture.md`、`docs/protocol.md`、`docs/windows-host-testing.md`。**所有已锁定技术栈、GPL-3.0 协议、Apple 浅色蓝白视觉与纯原生 GPU 窗口红线严禁推翻。**

---

## 1. 仓库、提交与成品坐标

| 项目 | 地址 / 说明 |
| :--- | :--- |
| **GitHub 仓库主页** | https://github.com/fireworks-chen/linkpulse （Public · `main` 分支 · `GPL-3.0-or-later`） |
| **Git 克隆地址（HTTPS / SSH）** | `https://github.com/fireworks-chen/linkpulse.git` · `git@github.com:fireworks-chen/linkpulse.git` |
| **Phase 2 基线** | `main`（含 Phase 0 + Phase 1 + Phase 2 Win 被控/Mac 主控闭环 + Windows 一键打包 CI + 本交接文档） |
| **Windows 一键被控包直链** | https://github.com/fireworks-chen/linkpulse/releases/download/win-host-latest/LinkPulse-Windows-Host-x64.zip （GitHub Actions `windows-latest` 实编通过，3.0 MB） |
| **GitHub Release 页面** | https://github.com/fireworks-chen/linkpulse/releases/tag/win-host-latest |
| **仓库内归档文档** | `docs/architecture.md` · `docs/protocol.md` · `docs/windows-host-testing.md` · `docs/handoff-phase2-win-dev.md` |
| **Stitch 锁定设计稿** | 项目 ID `7356578780177931268`（Apple 浅色蓝白克制体系 + UU 风格版式） |

---

## 2. 已锁定的不可变更红线

1. **开源协议（GPL-3.0-or-later）与串流内核**：
   - Windows 被控：托管 **Apollo**（`ClassicOldSong/Apollo`，Sunshine 分支 + 内置已签名 `SudoVDA` 虚拟显示器驱动）；
   - 四端主控串流协议：封装已内嵌的 `third_party/moonlight-common-c`（**必须使用其自带定制 ENet 子模块**，禁止替换为系统 `libenet`）；
   - macOS 被控（Phase 3，锁定 macOS 14+）：`ScreenCaptureKit` + `VideoToolbox` 兼容同一 Moonlight 协议；
   - 自研核心壁垒：`Control Server` + `linkpulse-core` 接管账号鉴权、设备在线发现、免 PIN 静默自动配对、桌面一体化托管以及 v2 外网 P2P 打洞。
2. **桌面远程画布架构红线**：
   - **严禁在 Tauri WebView 内播放真实远程视频流**；
   - 点击「进入桌面」必须由 Rust 侧 `linkpulse-player-native` 拉起独立纯原生 GPU 窗口（macOS：`NSWindow + Metal + VideoToolbox + AudioToolbox` 已实现；Windows：`Win32 + D3D11 + D3D11VA/NVDEC + Raw Input` 待在 Windows 真机补齐）。
3. **视觉与产品边界**：
   - 锁定 Apple 浅色蓝白配色（`#F5F5F7` / `#FFFFFF` / `#EFEFF4` / `#E5E5EA` / `#D8D8DF` / `#0066CC` / `#1D8348` / `#D70015` / `#1C1C1E`）与现有 1:1 界面动效；
   - v1 聚焦局域网直连（地址协商统一走 `ConnectionCandidate` + `TransportLayer`），不做远程协助设备码，主界面不单独罗列应用/窗口清单。

---

## 3. 总路线图与当前进度

| 阶段 | 核心目标 | 当前状态 |
| :--- | :--- | :---: |
| **Phase 0** | Monorepo 骨架 + Tauri 2 三屏 1:1 界面与动效 | ✅ 已完成 |
| **Phase 1** | Control Server（SQLite/Argon2/JWT/扫码/WS/SessionGrant/WOL/Dockerfile）+ `linkpulse-core`（mDNS/RTT/WOL）+ 桌面端真实状态联调 | ✅ 已完成 |
| **Phase 2A（当前节点）** | **Windows 被控 + macOS 主控核心闭环**：`moonlight-common-c` FFI + Apollo HTTP/mTLS 免 PIN 配对 + macOS 纯原生 Metal/VideoToolbox 窗口 + Windows `linkpulse-host` 守护进程与一键包 | ✅ 代码与 47/47 测试全部通过，待真机实流调优 |
| **Phase 2B（Win 真机补齐）** | Win↔Mac 真机实流微调 + Windows 主控端原生 D3D11/Raw Input 渲染窗口 + Windows 桌面端一体化托盘/安装器 | ⏳ 下一步（推荐在 Win 真机推进） |
| **Phase 3** | macOS 14+ 被控补齐（`ScreenCaptureKit` + `VideoToolbox` + 权限向导） | 待开始 |
| **Phase 4** | iOS（SwiftUI）& Android（Compose）通过 UniFFI 接入核心 | 待开始 |
| **Phase 5（v2）** | `TransportLayer` 挂载 EasyTier / ICE+STUN + 中继兜底实现外网穿透 | 待开始 |

---

## 4. 代码架构地图（全部已通过编译与测试）

| 模块 / 目录 | 职责与核心实现 | 验证状态 |
| :--- | :--- | :--- |
| `server/` | Axum + 内置 SQLite 控制面（账号 Argon2+JWT、扫码会话、`/ws/v1/signal` 双向信令含 `SilentPairPinRequested`/`SilentPairResult`、一次性 `SessionGrant`、WOL 代理、`Dockerfile`、`docker-compose.yml`） | `cargo test -p linkpulse-server` ✅ |
| `crates/linkpulse-proto/` | 全端共享协议 DTO、设备能力、候选地址、双向信令、`StreamTelemetry`、`InputEvent` | 全 workspace 复用 ✅ |
| `crates/linkpulse-core/` | Control Server HTTP/WS 客户端（指数退避重连 + 心跳）、本地 JSON 持久化、`_linkpulse._udp.local.` mDNS、UDP/TCP 实时 RTT 探针、102 字节 WOL 魔术包、`LinkPulseEngine` 统一编排 | 6/6 测试通过 ✅ |
| `crates/linkpulse-stream/` | `cc` 直编 `third_party/moonlight-common-c`（+定制 ENet + `nanors`）+ 静态 `openssl-sys`（免 cmake/免系统 libenet/免 expat）；RSA-2048/X.509 客户端身份；Apollo HTTP/mTLS `/serverinfo`、4 步零 PIN `/pair`、`/applist`、`/launch`、`/cancel` 与 `LiStartConnection` 封装 | 14/14 测试通过 ✅ |
| `crates/linkpulse-player-native/` | macOS Objective-C 纯原生 `NSWindow` + `CAMetalLayer`（零拷贝 NV12 着色器）+ `VideoToolbox` H.264/HEVC 硬解 + `AudioToolbox` Opus 解码 + 深空灰原生悬浮 HUD + 键鼠→Win32 VK 映射；非 macOS 端目前为 `stub_backend`（待补齐 Windows D3D11） | 11/11 测试通过 ✅ |
| `crates/linkpulse-host-win/` | Windows Apollo 自动发现/健康体检（`--doctor`）/进程托管、`POST https://127.0.0.1:47990/api/pin` 免重启零 PIN 配对、`sunshine_state.json` 原子写入兜底、可独立运行的 `linkpulse-host.exe` 守护进程 | macOS & `windows-latest` 15/15 均通过 ✅ |
| `apps/desktop/` | Tauri 2 桌面端（`src-tauri/src/streaming.rs` 串起 `LinkPulseEngine` → 零 PIN 配对 → Apollo `/launch` → `NativePlayerWindow` → `MoonlightSession`）+ React/TS/Tailwind/Motion 1:1 Apple 界面 | `pnpm build:desktop` & `cargo build -p linkpulse-desktop` ✅ |
| `scripts/windows/` + `.github/workflows/build-windows-host.yml` | Windows 一键安装向导（`1_一键安装并启动.bat` / `setup-windows-host.ps1`）与 GitHub Actions 自动测试、打包发布 `LinkPulse-Windows-Host-x64.zip` | GitHub Actions `51942391360` ✅ |

---

## 5. Windows 11 真机开发环境搭建

### 5.1 必装工具
1. **Git for Windows**（`git clone https://github.com/fireworks-chen/linkpulse.git`）
2. **Visual Studio 2022 Build Tools**（勾选 **使用 C++ 的桌面开发** + **Windows 11 SDK**）
3. **Rust（`rustup`）**：默认 `x86_64-pc-windows-msvc` 工具链（Rust 1.80+）
4. **Node.js 22/24 LTS + pnpm**（`corepack enable && corepack prepare pnpm@latest --activate`，仅开发 Tauri 桌面端时需要）
5. **Strawberry Perl**（仅当你在 Windows 本地编译 `linkpulse-stream` / `linkpulse-desktop` 时静态编译 `openssl-sys` 需要；**单独编译 `linkpulse-host-win` 与 `linkpulse-server` 无需 Perl**）
6. **Apollo（`ClassicOldSong/Apollo`）**：安装最新 Windows 安装包，**务必保持勾选内置已签名 SudoVDA 虚拟显示器驱动**，并在 `https://localhost:47990` 完成首次管理员账号密码设置。

### 5.2 Windows 常用开发命令（PowerShell）

```powershell
# 1. 拉取最新代码
git clone https://github.com/fireworks-chen/linkpulse.git
cd linkpulse

# 2. 单独编译/测试 Windows 被控守护进程（最快，无需 Perl/Node）
cargo test -p linkpulse-host-win --all-targets
cargo build --release -p linkpulse-host-win --bin linkpulse-host

# 3. 也可以在 Windows 本机跑 Control Server（或继续连 Mac / Docker NAS 上的服务端）
$env:LINKPULSE_BIND_ADDR = "0.0.0.0:8787"
cargo run --release -p linkpulse-server

# 4. 运行被控端体检与启动
.\target\release\linkpulse-host.exe --doctor --server http://<服务器IP>:8787 --apollo-user <Apollo账号> --apollo-pass <Apollo密码>
.\target\release\linkpulse-host.exe --server http://<服务器IP>:8787 --account <瞬连账号> --password <瞬连密码> --name "主力工作站" --apollo-user <Apollo账号> --apollo-pass <Apollo密码> --manage-apollo

# 5. 如需在 Windows 开发/启动 Tauri 2 桌面界面
pnpm install
pnpm typecheck:desktop
pnpm tauri:dev
```

---

## 6. Mac 主控 ↔ Windows 11 被控 真机联调验证清单

按以下顺序逐项实测并记录异常日志（Mac 端可设置 `RUST_LOG=linkpulse_stream=debug,linkpulse_player_native=debug,linkpulse_desktop=debug pnpm tauri:dev`，Windows 端可设置 `$env:RUST_LOG="linkpulse_host_win=debug,linkpulse_core=debug"`）：

- [ ] **自动发现与 RTT**：Mac 与 Win 登录同一账号后，Mac 左侧列表自动出现 Win 绿点在线并显示真实局域网延迟（预期 1~5ms）。
- [ ] **首次免 PIN 静默配对**：Mac 首次点击「进入桌面」，观察 Windows 控制台输出 `Zero-PIN pairing succeeded via Apollo /api/pin`，零人工输入 PIN 完成配对。
- [ ] **二次 mTLS 秒连**：断开后再次点击「进入桌面」，验证直接跳过 `/pair` 走 mTLS `/launch` 秒开。
- [ ] **SudoVDA 虚拟屏与画质**：测试流畅（1080P 60）/ 均衡（2K 60）/ 原画（4K 120）三档画质、Apollo 动态虚拟屏是否正常匹配分辨率、是否存在黑屏或色偏（当前 Mac NV12 着色器默认请求 4:2:0 8-bit HEVC，若实测发现 10-bit/HDR/色彩空间偏差可重点校准 `macos_player.m` 与 `StreamConfig`）。
- [ ] **声音**：确认 Windows 系统音频通过 Opus 48kHz 正常在 Mac 播放，HUD 静音开关有效且无明显音画不同步。
- [ ] **键鼠操控**：验证绝对鼠标定位精度（含窗口缩放/黑边比例）、相对鼠标锁定、滚轮/触控板双指滚动、中英文与常用快捷键（`Ctrl+C/V`、`Alt+Tab`、`Win` 键）、观看模式屏蔽输入以及 `Cmd+Ctrl+Option` / 长按 `Esc` 释放捕获。
- [ ] **断开与异常恢复**：点击原生 HUD 红色「断开」或直接关闭原生窗口，确认 Apollo 会话干净结束（`/cancel`）、Mac 主界面恢复正常且可再次重连。
- [ ] **离线与 WOL**：关闭 `linkpulse-host.exe` 确认 Mac 端秒级变灰离线；Windows 休眠/关机后从 Mac 点击「唤醒设备」验证局域网 WOL 魔术包。

---

## 7. Windows 真机下一阶段研发优先级

1. **P0 — 真机实流联调修复（最高优先）**：
   - 基于上述清单实测 Mac 控制 Windows 11 的真实体验，修掉所有连接、首帧 IDR、虚拟屏分辨率、鼠标坐标/滚轮方向、音频缓冲或断流重连细节问题，把局域网实测延迟压到 **≤ 15ms**。
2. **P1 — 补齐 Windows 主控端原生 GPU 串流窗口（`crates/linkpulse-player-native`）**：
   - 新增 `src/sys_windows.rs`（基于 `windows` crate）：`Win32` 独立原生窗口 + `Direct3D 11` SwapChain（关闭 VSync 队列）+ `Media Foundation` / `D3D11VA` 硬解（NV12 零拷贝 SRV 渲染）+ `Raw Input` 键鼠捕获 + `WASAPI` Opus 播放 + 原生顶栏悬浮 HUD，使 Windows 也能完美作为主控端。
3. **P2 — Windows 一体化体验与自动打包**：
   - 将 `linkpulse-host-win` 与 Windows 版 Tauri 2 桌面端融合（在桌面端左侧「允许本机被远程」开关直接托管 Apollo 与免 PIN 静默配对，同时保留托盘常驻与 Windows Service 可选模式）；
   - 扩展 `.github/workflows/` 同时自动打出 Windows 桌面端安装包（NSIS/MSI）与 macOS `.dmg`。
4. **P3 — 进入 Phase 3（macOS 14+ 被控端）与 Phase 4（iOS / Android 原生主控）**。

---

## 8. Windows 端 Antigravity 新会话开场提示词（可直接复制）

```text
请先完整阅读仓库中的交接与基线文档：
- docs/handoff-phase2-win-dev.md
- docs/architecture.md
- docs/protocol.md
- docs/windows-host-testing.md

所有既定决策（GPL-3.0 协议、Apollo + SudoVDA + moonlight-common-c 定制 ENet、Rust 共享核心 + Tauri 2 + 纯原生 GPU 串流窗口红线、Apple 浅色蓝白 1:1 视觉动效）均已锁定，请严格遵守。

我现在在 Windows 11 真机上开展实机联调与后续开发：
1. 先协助我检查本机 Windows 环境（Apollo + SudoVDA、端口、防火墙、linkpulse-host 运行状态）并与 Mac 主控端跑通真实画面、声音与键鼠操控，定位并修复联调中发现的任何问题；
2. 实机串流稳定后，按交接文档继续推进 Windows 端原生 D3D11 串流窗口或桌面端一体化托管。
```
