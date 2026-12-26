# 轨道 C 独立实施方案：macOS 极简一体化方案（仅 M1+ & macOS 25/26+，Plan 03）

- **所属分支 / 仓库**：
  - **C1（独立外部引擎仓，今天即刻可并行）**：新建 `fireworks-chen/linkpulse-engine-mac`（基于 `LizardByte/Sunshine` 固定 commit 如 `b140175ee1`，`GPL-3.0-only`）
  - **C2 + C3（主仓 macOS 分支）**：`feat/track-c-macos`（可在你的 M1–M4 Mac 上与 Windows 线完全并行开工，**零文件冲突**）
- **锁定硬件与系统硬门槛**：
  - **仅 Apple Silicon (`arm64`，M1 及以上) + macOS 25+（Apple 2025 年起的 macOS 26 Tahoe 及以上，SDK 15.0+；研发期允许 `LINKPULSE_MAC_HOST_MIN_MAJOR=15` 在 Sequoia 15 联调）**；
  - 彻底砍掉 Intel `x86_64` 被控、旧 `AVFoundation`、`BlackHole` 虚拟声卡、macOS 12–14 兼容分支、Qt6 托盘、Vite Web UI 与付费闭源 `VirtualHIDBroker.app`；
  - 低于门槛的旧 Mac / Intel Mac **自动优雅降级为「仅主控模式」**（完整原生 Metal+VideoToolbox 主控，永不弹窗、不报错、不启引擎）。

---

## 一、独占文件边界（严禁越界，零合并冲突）

| 归属 | 精确路径 | 严禁修改区域 |
| :--- | :--- | :--- |
| **C1 独占（外部仓）** | `fireworks-chen/linkpulse-engine-mac/**` | 不碰 `linkpulse` 主仓 |
| **C2 独占（主仓）** | `crates/linkpulse-host-mac/**`（`Cargo.toml`、`build.rs`、`native/mac_host_bridge.{h,m}`、`src/{lib,gate,permissions,display_guard,supervisor,keychain,virtual_display,host_control}.rs`）<br>`apps/desktop/src-tauri/src/mac_host.rs` | **严禁修改**：`crates/linkpulse-proto/**`、`crates/linkpulse-core/**`、`crates/linkpulse-stream/**`、`crates/linkpulse-host-win/**`、`apps/desktop/src/**`、`apps/desktop/src-tauri/{Cargo.toml,tauri.conf.json,src/{lib,host_bridge,streaming,tray_lifecycle,win_host}.rs}`、`crates/linkpulse-player-native/{build.rs,build_windows.rs,src/{lib,sys_windows/**}.rs}` |
| **C3 独占（主仓）** | `crates/linkpulse-player-native/{build_macos.rs,src/sys_macos.rs,native/macos_player.{h,m}}`<br>`apps/desktop/src-tauri/{tauri.macos.conf.json,Info.plist,Entitlements.mac.plist}`<br>`scripts/macos/**`<br>`.github/workflows/build-macos-allinone.yml` | 同上（macOS 专属打包覆盖写进 `tauri.macos.conf.json`，绝不改动公共 `tauri.conf.json`） |

---

## 二、子模块 C1：独立引擎仓 `linkpulse-engine-mac`（6 个原子 Patch，<350 行）

仅构建单一纯 `arm64` Mach-O 可执行文件 **`linkpulse-mac-engine`**（直接放进 `瞬连 LinkPulse.app/Contents/MacOS/`，**不套嵌套 `.app`** 以确保与主 App 共享唯一 TCC 权限条目）：
1. **`01-strip-tray-webui-broker-updates`**：锁定 `-DSUNSHINE_ENABLE_TRAY=OFF -DBUILD_DOCS=OFF -DBUILD_TESTS=OFF -DSUNSHINE_BUILD_HOMEBREW=OFF -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0`；删除 `web-ui` NPM 构建与 `assets/web`；移除 `updates::start` 与 Qt6 托盘；强制 `gamepad_driver = "none"` / `controller = false`（彻底隔离闭源付费 Broker）；`publish.cpp` 默认受 `enable_discovery = false` 控制不发 `_nvstream._tcp`。
2. **`02-apple-silicon-sck-vt-tap-only`**：`display.mm` 仅保留 `ScreenCaptureKit` + `vt_encoder.mm`（保留上游实测 Apple Silicon 调优：禁用 `EnableLowLatencyRateControl` + 2x 虚拟 timescale/bitrate 提频 + `max_frames_in_flight=2` + `DataRateLimits=1.5x` + 可选 HDR10）；`video.cpp` 仅注册 `videotoolbox`（砍掉软编）；`microphone.mm` / `av_audio.mm` 仅保留 **Core Audio Process Tap**（免驱 + 支持 `CATapMuted` 本机静音；失败返回 `nullptr` 走 **A4 静音保活不黑屏**并记录 `audio_degraded = true`）。
3. **`03-disable-autostart-prompts-and-paths`**：移除 `main.cpp` / `misc.mm` 启动自动弹权限窗、`request_startup_system_audio_permission()` 与 `permission_watcher` `fork+execv` 自重启；`platf::appdata()` 优先读 `LINKPULSE_ENGINE_DATA_DIR`（默认 `~/Library/Application Support/io.linkpulse.desktop/host/`）。
4. **`04-ports-parent-watchdog-and-applist`**：默认基准端口统一为 **`48189`**（HTTPS `48184` / HTTP `48189` / Video `48198` / Control `48199` / Audio `48200` / RTSP `48210`）；预置仅含 `Desktop` 的 `apps.json`；加入 macOS `kqueue(EVFILT_PROC, NOTE_EXIT)` 父进程退出哨兵，主 App 崩溃或强杀后 200ms 内释放 `SCStream`/Tap/`IOPMAssertion` 自毁。
5. **`05-loopback-bearer-ipc-otp-and-viewonly`**：改造 `src/confighttp.cpp`，删光 HTML/BasicAuth，强制仅听 `127.0.0.1:0` + 校验 `LINKPULSE_CORE_TOKEN` Bearer；向 stdout 打印与 Win 引擎完全同构的握手行：
   `LINKPULSE_CORE_READY {"port":<u16>,"pid":<u32>,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64hex>"}`
   提供精简内部 JSON 接口：`/internal/health`（含 `last_sc_error_code` / `audio_state` / `view_only_enforced`）、`/internal/otp`（兼容 Apollo `otpauth` 180s 免重启配对）+ `/internal/pin`、`/internal/clients/{list,update_permission,revoke}`、`/internal/input-mode`（`src/input.cpp` 实时门控键鼠实现 P1→P0 **不断流热升级**）、`/internal/display-target`、`/internal/session/disconnect`、`/internal/shutdown`。
6. **`06-ci-arm64-static-verify`**：`.github/workflows/build-engine-mac.yml`（`macos-15` arm64 runner），静态链全部非系统库，末尾强制 `otool -L linkpulse-mac-engine` 断言**零 `/opt/homebrew` 或 `/usr/local` 动态库依赖**，发布 `linkpulse-mac-engine-arm64.tar.gz` + SHA-256。

---

## 三、子模块 C2：`crates/linkpulse-host-mac/` + `mac_host.rs`（极简降级矩阵）

1. **ObjC 探针桥（`native/mac_host_bridge.{h,m}` + `build.rs`）**：
   - `sysctlbyname("hw.optional.arm64")` + `NSProcessInfo.operatingSystemVersion` 门禁检测；
   - `CGPreflight/RequestScreenCaptureAccess`、`CGPreflight/RequestPostEventAccess`、`NSWorkspace` 隐私页深链；
   - `CGSessionCopyCurrentDictionary` 锁屏检测 (`CGSSessionScreenIsLocked`)、`CGGetActiveDisplayList` + `IOPMAssertionDeclareUserActivity` 唤醒与防熄屏；
   - 可选 `CGVirtualDisplay` 软反射（`NSClassFromString`，默认关闭，仅合盖无屏或高级开关尝试，失败自动熔断回落物理屏）。
2. **M1+ / macOS 25/26+ 极简四维降级状态机（直接输出 `HOST_CONTRACT_VERSION = 1` 的 `HostRuntimeStatus`）**：

| 维度 | 触发条件 | 自动降级行为与返回码 |
| :--- | :--- | :--- |
| **系统/芯片门禁** | 非 `arm64`（Intel）或 `os_major < 25`（且未设开发覆写） | `ControllerOnlyFallback` + `UnsupportedHardwareOrOs`，隐藏/禁用被控开关，0 弹窗、0 子进程，主控完全正常 |
| **隐私权限分层** | 主控模式（未开被控） | **0 权限打扰，0 引擎子进程** |
| | P2 缺录屏权限 | 拦引擎启动，返 `PermissionScreenRecording`，引导三步可视化向导 + 一键跳转 `Privacy_ScreenCapture` |
| | P1 有录屏、缺辅助功能 | **照常启动引擎并自动下发 `view_only_enforced = true`**，画面声音秒开；每 1.5s 轮询授权，勾选后**不断流热升级完整控制** |
| | Sequoia/Tahoe 月度 SCK 复检断流 (`-3801/-3817`) | 返 `SckMonthlyRecheckRequired` 友好引导点击允许继续共享，不黑屏 |
| **音频降级** | Core Audio Process Tap 权限缺失或失败 | `AudioCaptureMode::UnavailableMuted` + `AudioCaptureDegraded` —— **视频照常秒开**，HUD 轻提示修复 |
| **锁屏 / 合盖 / 编码** | 锁屏 / 0 活跃屏 / 主控请求 AV1 或 4:4:4 | 锁屏直接返 `ScreenLocked`；合盖先唤醒→可选虚拟屏→返 `NoActiveDisplay`；AV1/4:4:4 静默降级为 VideoToolbox HEVC 4:2:0 |

3. **安全与契约对齐**：
   - `supervisor.rs` 懒启动 `Contents/MacOS/linkpulse-mac-engine`，`set_allow_remote(false)` 先断流再关进程；
   - `keychain.rs` 基于 `Security.framework` 实现轨道 A 的 `SecretVault`；
   - `apps/desktop/src-tauri/src/mac_host.rs` 导出 `create_host_controller(data_dir, app_handle) -> Arc<dyn HostControlContract>`。

---

## 四、子模块 C3：`macos_player.m` 实流缺陷修复 + 单 `.app` 签名公证 CI

1. **`crates/linkpulse-player-native/native/macos_player.{h,m}` & `sys_macos.rs`（5 项向后兼容增强）**：
   - 修复 P0 卡死隐患（`macos_player.m:1916`）：将 `[layer nextDrawable]` 移出 `_renderLock` 并设 `allowsNextDrawableTimeout = NO`；
   - 修复 P0 失焦卡键（`macos_player.m:1824`）：追踪按键位图，在 `windowDidResignKey:` / `windowWillClose:` / 切仅观看时补发全部 `KEY_UP`；
   - 补齐 `lp_player_rendered_frame_count()`（Metal commit 后原子自增供真实 FPS 遥测）、`LP_CONTROL_TOGGLE_VIEW_ONLY(6)`、`LP_CONTROL_SEND_CTRL_ALT_DEL(7)`、`LP_CODEC_AV1(3)`（M3/M4 硬解）；
   - 支持 **10-bit HEVC (`P010`)** 零拷贝（`kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange` → `R16Unorm`/`RG16Unorm`）；
   - 监听 `kAudioHardwarePropertyDefaultOutputDevice` 热切耳机重建 `AudioQueue`，取消静音前 `AudioQueueReset` 防爆音。
2. **单 `.app` 打包、Hardened Runtime 与 Apple Notarization CI**：
   - `tauri.macos.conf.json` + `Info.plist`（仅声明 `ScreenCapture` / `AudioCapture` / `LocalNetwork` / Bonjour `_linkpulse._udp`，无 `Microphone`）+ `Entitlements.mac.plist`（Hardened Runtime 无 Sandbox）；
   - `scripts/macos/package_and_notarize.sh` + `.github/workflows/build-macos-allinone.yml`（`macos-15` arm64）：拉取 C1 引擎放 `Contents/MacOS/linkpulse-mac-engine` → 先签内部引擎再签主 `.app` → 打 `LinkPulse-macOS-arm64.dmg` → `notarytool` 公证 + `stapler` 装订（无证书自动降级 ad-hoc 供开发冒烟）。

---

## 五、可直接复制的 macOS 编码 Agent 启动 Prompt

### Prompt C1（独立引擎仓 `linkpulse-engine-mac` 工程师 Agent）
```text
你是 LinkPulse macOS 被控引擎工程师（轨道 C1），负责在独立仓库 linkpulse-engine-mac（基于 LizardByte/Sunshine 固定 commit 如 b140175ee1，GPL-3.0-only）构建极简无头 Apple Silicon (arm64) 引擎二进制 linkpulse-mac-engine，绝对不要修改 LinkPulse 主仓库代码。

【硬约束】
- 仅支持 Apple Silicon (arm64) + macOS 15.0+ SDK（目标运行环境 macOS 25/26+）；彻底抛弃 Intel x86_64、AVFoundation 画面采集、BlackHole/麦克风音频、Qt6 托盘、Vite Web UI、自动更新与付费 VirtualHIDBroker 手柄。
- 对外零 Sunshine 界面/托盘/Bonjour(_nvstream._tcp)/Web 端口；默认配置目录优先读 LINKPULSE_ENGINE_DATA_DIR（默认 ~/Library/Application Support/io.linkpulse.desktop/host/）。

【6 项原子 Patch 交付】
1. 01-strip-tray-webui-broker-updates：锁 -DSUNSHINE_ENABLE_TRAY=OFF、移除 web-ui NPM 构建与 assets/web、禁 updates::start、锁 gamepad_driver=none、publish.cpp 默认尊重 enable_discovery=false 不发 _nvstream._tcp。
2. 02-apple-silicon-sck-vt-tap-only：display.mm 仅留 ScreenCaptureKit + vt_encoder.mm（保留 Apple Silicon 标准编码+2x 虚拟帧率/码率提频+max_frames_in_flight=2+DataRateLimits=1.5x）；video.cpp 仅留 videotoolbox；microphone.mm/av_audio.mm 仅留 Core Audio Process Tap（失败返 nullptr 实现 A4 静音保活不黑屏，记录 audio_degraded 状态）。
3. 03-disable-autostart-prompts-and-paths：移除 main.cpp/misc.mm 中自动弹权限窗、startup 音频探测与 permission_watcher fork+execv 自重启；platf::init() 不阻塞控制面启动；appdata() 改读 LINKPULSE_ENGINE_DATA_DIR。
4. 04-ports-parent-watchdog-and-applist：默认基准端口改为 48189（HTTPS 48184 / HTTP 48189 / Video 48198 / Control 48199 / Audio 48200 / RTSP 48210）；预置仅含 Desktop 的 apps.json；增加 kqueue(EVFILT_PROC, NOTE_EXIT) 父进程退出 200ms 自毁哨兵。
5. 05-loopback-bearer-ipc-otp-and-viewonly：改造 confighttp.cpp 删除所有 HTML/静态路由与 BasicAuth，强制监听 127.0.0.1:0 并校验启动 env LINKPULSE_CORE_TOKEN 的 Authorization: Bearer；绑定后 stdout 打印并 flush 单行 LINKPULSE_CORE_READY {"port":<u16>,"pid":<u32>,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64hex>"}；实现 /internal/health（含 last_sc_error_code/audio_state/view_only_enforced）、/internal/otp（兼容 Apollo otpauth 180s 免重启配对）+ /internal/pin、/internal/clients/{list,update_permission,revoke}、/internal/input-mode（src/input.cpp 不断流热切 view_only_enforced）、/internal/display-target、/internal/session/disconnect、/internal/shutdown。
6. 06-ci-arm64-static-verify：新增 .github/workflows/build-engine-mac.yml（macos-15 arm64），确保 otool -L linkpulse-mac-engine 零 /opt/homebrew 或 /usr/local 依赖，发布 arm64 tar.gz + SHA256。

完成后提交 otool -L、Bearer 鉴权测试、OTP/view_only 热切换测试与父死自毁测试结果。
```

### Prompt C2+C3（主仓 macOS 工程师 Agent — 被控托管 + 主控微调 + 签名公证 CI）
```text
你是 LinkPulse macOS 核心研发工程师（轨道 C2 + C3），工作目录为 linkpulse 仓库（独立分支 feat/track-c-macos，M1+ macOS 环境）。请先阅读 docs/architecture.md、plan_00_parallel_orchestration_and_contracts.md、plan_03_track_c_macos_m1_25plus_standalone.md、crates/linkpulse-host-mac/src/lib.rs、crates/linkpulse-player-native/src/sys_macos.rs 与 native/macos_player.m。

【严格文件所有权红线 — 零合并冲突】
- 仅允许创建/修改：
  1) crates/linkpulse-host-mac/**
  2) apps/desktop/src-tauri/src/mac_host.rs
  3) apps/desktop/src-tauri/{tauri.macos.conf.json,Info.plist,Entitlements.mac.plist}
  4) crates/linkpulse-player-native/{build_macos.rs,src/sys_macos.rs,native/macos_player.h,native/macos_player.m}
  5) scripts/macos/** 与 .github/workflows/build-macos-allinone.yml
- 严禁修改轨道 A/B 文件：crates/linkpulse-proto/**、crates/linkpulse-core/**、crates/linkpulse-stream/**、crates/linkpulse-host-win/**、crates/linkpulse-player-native/{build.rs,build_windows.rs,src/{lib,annexb,geometry,keymap,sys_windows/**}.rs}、apps/desktop/src/**、apps/desktop/src-tauri/{Cargo.toml,tauri.conf.json,src/{lib,host_bridge,streaming,tray_lifecycle,win_host}.rs}。
- 架构红线：GPL-3.0-or-later；严禁 WebView 播放视频流；对外零 Sunshine 品牌/界面；仅针对 M1+ arm64 & macOS 25/26+（开发联调允许 LINKPULSE_MAC_HOST_MIN_MAJOR=15 覆写），低于门槛自动降级 ControllerOnlyFallback。

【任务一：C2 — linkpulse-host-mac + mac_host.rs（对齐冻结 HostControlContract v1）】
1. 新增 native/mac_host_bridge.{h,m} 与 build.rs：实现 arm64/OS 版本检测、CGPreflight/RequestScreenCaptureAccess、CGPreflight/RequestPostEventAccess、NSWorkspace 隐私页深链、CGSessionCopyCurrentDictionary 锁屏检测、CGGetActiveDisplayList 活跃屏检测与 IOPMAssertionDeclareUserActivity 唤醒，以及 NSClassFromString 软反射可选 CGVirtualDisplay（失败熔断回落，不崩溃）。
2. 在 crates/linkpulse-host-mac/src/ 实现：
   - gate.rs：M1+ 与 macOS 25+ 门禁（低于门槛返回 ControllerOnlyFallback + UnsupportedHardwareOrOs）；
   - permissions.rs：P0/P1/P2 状态机（P2 缺录屏拦引擎返 PermissionScreenRecording；P1 有录屏缺辅助功能启动引擎并下发 view_only_enforced=true，后台 1.5s 轮询授权后不断流热升级；监听 SCK -3801/-3817 返 SckMonthlyRecheckRequired；音频失败返 UnavailableMuted + AudioCaptureDegraded 不阻断视频）；
   - display_guard.rs：锁屏返 ScreenLocked；合盖无屏先唤醒再试可选虚拟屏，全失败返 NoActiveDisplay；
   - supervisor.rs：懒启动 Contents/MacOS/linkpulse-mac-engine（传 256-bit LINKPULSE_CORE_TOKEN、解析 LINKPULSE_CORE_READY），allow_remote=false 真断流停进程，封装全量 /internal/* 客户端；
   - keychain.rs：基于 Security.framework 实现 SecretVault；
   - host_control.rs + apps/desktop/src-tauri/src/mac_host.rs：导出 create_host_controller 实现轨道 A 冻结的 HostControlContract（若当前分支尚未合入轨道 A Wave 0，先在 crate 内用同名镜像 Trait + MockLoopbackEngine 跑通全部单测）。

【任务二：C3 — macos_player.m 实流缺陷修复 + 单 .app 公证 CI】
1. 修复 crates/linkpulse-player-native/native/macos_player.{h,m} & sys_macos.rs（保持现有 FFI 签名 100% 向后兼容）：
   - 将 [layer nextDrawable] 移出 _renderLock 并设 allowsNextDrawableTimeout=NO 修复主线程卡死隐患；
   - 追踪按键位图，在 windowDidResignKey:/windowWillClose: 补发 KEY_UP 修复远端卡键；
   - 新增 lp_player_rendered_frame_count()、LP_CONTROL_TOGGLE_VIEW_ONLY(6)、LP_CONTROL_SEND_CTRL_ALT_DEL(7)、LP_CODEC_AV1(3) 与 10-bit HEVC P010 零拷贝支持；
   - 监听 CoreAudio 默认输出设备热切换重建 AudioQueue，取消静音前 AudioQueueReset 防爆音。
2. 新增 tauri.macos.conf.json、Info.plist（仅声明 ScreenCapture/AudioCapture/LocalNetwork/Bonjour _linkpulse._udp，无 Microphone）、Entitlements.mac.plist（Hardened Runtime 无 Sandbox）、scripts/macos/package_and_notarize.sh 与 .github/workflows/build-macos-allinone.yml（拉取 C1 arm64 引擎放入 Contents/MacOS/、内外部逐层签名、DMG、notarytool 公证与 stapler 装订，无证书降级 ad-hoc）。

【验收】
运行 cargo test -p linkpulse-host-mac --all-targets 与 cargo test -p linkpulse-player-native --all-targets 全绿，确保单测覆盖门禁降级、P2/P1/P0 权限热升级、A4 静音保活、锁屏/合盖错误码、MockLoopbackEngine 全接口与 Metal/VT/Opus 探针后汇报结果。
```
