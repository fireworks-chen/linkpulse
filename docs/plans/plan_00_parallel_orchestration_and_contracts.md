# 瞬连（LinkPulse）多智能体并行研发总调度与冻结契约（Plan 00）

> [!IMPORTANT]
> 本文件是 **轨道 A（共享核心）**、**轨道 B（Windows 独立线）**、**轨道 C（macOS M1+ & 25/26+ 独立线）** 多个编码智能体并行开发时的**唯一真相源（Single Source of Truth）**。所有智能体必须严格遵守此处的端口分配、Rust Trait 签名、JSON-RPC 方法名和文件所有权边界，确保多分支/多机器并行编写**零合并冲突**。

---

## 一、已锁定产品与平台硬边界

1. **融合单应用**：Windows / macOS 各仅一个「瞬连 LinkPulse」应用，对外**零 Apollo / Sunshine 品牌、界面、托盘、开始菜单项、独立卸载项或 Web UI**（GPL-3.0 归属声明收纳于「关于 / 开源许可」页与 `LICENSE`）。
2. **苹果端极简基线**：**仅支持 Apple Silicon（M1 及以后，`arm64`）+ macOS 25+（即 Apple 2025 年起的 macOS 26 Tahoe 及以上，构建 SDK 15.0+；研发联调允许 `LINKPULSE_MAC_HOST_MIN_MAJOR=15`）**；彻底抛弃 Intel 被控、AVFoundation、BlackHole 与 macOS 12–14 历史包袱，低于门槛自动降级为「仅主控模式」。
3. **局域网优先 + 同账号强预留**：现阶段默认 **免账号、免部署 Control Server**（`RemoteAuthPolicy::LanLocalTrust`），局域网自动发现 + 首次人工确认/扫码 + `spki-sha256` 证书固定；完整保留现有 `server/` 与账号钩子（`RemoteAuthPolicy::SameAccountRequired`），后续开启即升级为「仅同账号可远程 + 外网 P2P」。
4. **手机端**：iOS / Android **纯主控，绝不做被控**（排在桌面三轨道稳定后基于同一冻结契约推进）。
5. **架构红线**：`GPL-3.0-or-later`；严禁在 WebView 播放远程视频流；严禁替换 `moonlight-common-c` 自带定制 ENet；保持 Apple 浅色蓝白视觉体系。

---

## 二、多智能体并行拓扑与合流顺序

你最多可**同时开启 5 个独立编码智能体**（或合并为 3 个）：

```mermaid
flowchart LR
    W0["Wave 0 (1天)\n轨道 A 提交冻结契约骨架\n合入 main"]
    W0 --> A["Agent A\n共享核心 · LAN-First · 桌面UI\n分支: feat/track-a-core-lan"]
    W0 --> B23["Agent B2+B3 (Win机)\nLinkPulseService · SudoVDA · D3D11\n分支: feat/track-b-windows"]
    W0 --> C23["Agent C2+C3 (Mac机)\nlinkpulse-host-mac · macos_player · 公证CI\n分支: feat/track-c-macos"]
    B1["Agent B1 (即刻并行)\n独立仓: linkpulse-engine-win\nApollo 5 原子补丁 + MSYS2 CI"]
    C1["Agent C1 (即刻并行)\n独立仓: linkpulse-engine-mac\nSunshine arm64 6 原子补丁 + CI"]
    B1 -.->|"发布 Release ZIP + SHA256"| B23
    C1 -.->|"发布 Release TAR.GZ + SHA256"| C23
    A --> M["合流集成验证\n(按 A → B → C 机械合并)"]
    B23 --> M
    C23 --> M
```

- **马上就能并行的**：`Agent B1`（独立 Win 引擎仓）、`Agent C1`（独立 Mac 引擎仓）与 `Agent A (Wave 0)` **今天第 1 分钟即可三路同时开工**，彼此完全独立！
- **Wave 0 合入 `main` 后（约半天~1 天）**：`Agent A`（继续 Step A2–A4）、`Agent B2+B3`（Windows 机）、`Agent C2+C3`（Mac 机）同时从 `main` 切独立分支并行冲刺，**零文件重叠**！

---

## 三、统一端口分配表（Win / Mac / 协议全局锁定）

为确保与用户本机已有 Sunshine / Apollo / GeForce Experience 100% 和平共存，全线采用独立 LinkPulse 端口基址 **`48189`**（不再占用 `47989/47990`）：

| 通道 | 协议 | 默认端口 | 说明 |
| :--- | :---: | :---: | :--- |
| GameStream HTTPS (mTLS) | TCP | **`48184`** | `base - 5`，配对后全部受信任请求与 `/launch` |
| GameStream HTTP | TCP | **`48189`** | 基准端口，`/serverinfo` 与初始握手 |
| LinkPulse 局域网配对控制口 | TCP | **`48191`** | `lan_ctrl_port`，仅处理 `/lp/v1/info`、`pair/request`、`pair/redeem` |
| 视频 RTP + FEC 流 | UDP | **`48198`** | `base + 9` |
| 控制与键鼠输入 ENet | UDP | **`48199`** | `base + 10` |
| 音频 Opus RTP 流 | UDP | **`48200`** | `base + 11` |
| RTSP 会话协商 | TCP / UDP | **`48210`** | `base + 21`（Windows 防火墙**必须显式放行 TCP 48210**） |
| mDNS 服务发现 | UDP | **`5353`** | `_linkpulse._udp.local.`（关闭引擎自带 `_nvstream._tcp`） |
| 引擎内部受控 API | TCP | **`127.0.0.1:0`** | 系统随机临时回环口 + 每进程 256-bit `LINKPULSE_CORE_TOKEN` Bearer 鉴权，局域网不可达 |

---

## 四、冻结跨轨道契约（`HOST_CONTRACT_VERSION = 1`）

### 4.1 引擎就绪握手协议（B1 Win 引擎与 C1 Mac 引擎完全同构）
两个无头引擎在绑定 `127.0.0.1:0` 成功后，必须向 `stdout` 打印并立即 `fflush` 以下单行 JSON：
```text
LINKPULSE_CORE_READY {"port":54321,"pid":12345,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64_lowercase_hex>"}
```

### 4.2 统一 `HostControlContract` 方法表（Rust Trait + JSON-RPC 2.0 严格 1:1 对齐）
Rust Trait 定义于 `crates/linkpulse-core/src/host_control.rs`，DTO 定义于 `crates/linkpulse-proto/src/{permission,host_contract,auth_policy,lan_pair}.rs`；Windows Named Pipe (`\\.\pipe\LinkPulse.HostCtrl`) 与 macOS 内部控制器均严格实现以下方法：

| Rust Trait 方法 | JSON-RPC 2.0 方法名 | 行为硬约束 |
| :--- | :--- | :--- |
| `status() -> HostRuntimeStatus` | `host.get_status` | 返回实时 `support_level`、`engine_running`、`host_spki_sha256`、`degradation` 与真实 `HostCapabilities` |
| `probe(allow_remote: bool) -> HostRuntimeStatus` | `host.probe` | 刷新硬件/驱动/权限探针，按需自检引擎 |
| `set_allow_remote(allow: bool)` | `host.set_allow_remote` | **`allow = false` 必须先踢断全部活跃会话再真正停止引擎进程** |
| `issue_engine_otp(client_name)` | `host.issue_otp` | 调回环引擎生成 180s 一次性 `{pin, passphrase}` |
| `submit_engine_pin(pin, client_name)` | `host.submit_pin` | 兼容/兜底 4 位 PIN 免重启提交 |
| `list_clients()` | `host.clients.list` | 列出引擎内全部已配对客户端与实时权限 |
| `update_client_permission(uuid, perm, always_vdisp)` | `host.clients.update_permission` | **配对后必调**（修复 Apollo 第 2 台设备仅获 `view\|list` 陷阱），支持会话内热切观看/控制 |
| `revoke_client(uuid)` | `host.clients.revoke` | 撤权并立刻踢下线 |
| `disconnect_session(uuid: Option<&str>)` | `host.session.disconnect` | 主动断开指定或全部活跃会话 |
| `send_sas()` | `host.input.send_sas` | Win Session 0 注入 `Ctrl+Alt+Del`；macOS 返 `Unsupported` |
| `open_permission_settings(kind)` | `host.open_permission_settings` | macOS 直达系统设置隐私页；Win 返回 `Ok(())` |
| `shutdown()` | `host.shutdown` | 退出桌面端时干净释放句柄（Win 不强杀系统服务） |

### 4.3 跨平台权限语义（`LinkPulsePermission` ↔ Apollo `crypto::PERM`）
- `PermissionPreset::FullControl`（本人设备默认）、`PermissionPreset::ViewOnly`（内核级禁输入与剪贴板）、`PermissionPreset::Custom`；
- 精确位映射（对齐 Apollo `src/crypto.h`）：`controller=1<<8, touch=1<<9, pen=1<<10, mouse=1<<11, kbd=1<<12, clipboard_set=1<<16, clipboard_read=1<<17, file_upload=1<<18, file_download=1<<19, server_cmd=1<<20, list=1<<24, view=1<<25, launch=1<<26`。

### 4.4 「同账号才能远程」预留策略（`RemoteAuthPolicy`）
- `LanLocalTrust`（当前默认：零账号、零 Control Server，局域网证书固定直连）；
- `SameAccountPreferred`（过渡态：同账号免密 + 兼容局域网已信任）；
- `SameAccountRequired`（后续目标态：强制携带 Control Server 签发的 `AccountTrustAssertion`，非同账号拒绝配对与会话，保留现有 `server/` 零浪费）。

---

## 五、零冲突文件所有权总表（铁律：严禁跨界编辑）

| 轨道 | 独占文件 / 目录 | 绝不可触碰区域 |
| :--- | :--- | :--- |
| **轨道 A**（共享核心 + 通用壳 + 前端） | `crates/linkpulse-proto/**`、`crates/linkpulse-core/**`、`crates/linkpulse-stream/**`、`crates/linkpulse-ffi/**`、`crates/linkpulse-player-native/{build.rs,src/{lib,annexb,geometry,keymap}.rs}`、`apps/desktop/src-tauri/{Cargo.toml,src/{lib,host_bridge,streaming,tray_lifecycle}.rs}`、`apps/desktop/src/**` | 仅在 Wave 0 建好 `win_host.rs`、`mac_host.rs`、`sys_windows/mod.rs`、`build_windows.rs`、`build_macos.rs` 占位骨架，此后绝不再碰 |
| **轨道 B1**（Win 引擎独立仓） | 新建独立仓库 `fireworks-chen/linkpulse-engine-win` | 不碰 `linkpulse` 主仓 |
| **轨道 B2+B3**（Windows 主仓） | `crates/linkpulse-host-win/**`、`apps/desktop/src-tauri/src/win_host.rs`、`crates/linkpulse-player-native/{build_windows.rs,src/sys_windows/**,shaders/**}`、`scripts/windows/**`、`.github/workflows/build-windows-*.yml` | 严禁碰 `proto/core/stream/host-mac/sys_macos/macos_player/lib.rs/host_bridge.rs/streaming.rs/tray_lifecycle.rs/apps/desktop/src/**` |
| **轨道 C1**（Mac 引擎独立仓） | 新建独立仓库 `fireworks-chen/linkpulse-engine-mac` | 不碰 `linkpulse` 主仓 |
| **轨道 C2+C3**（macOS 主仓） | `crates/linkpulse-host-mac/**`、`apps/desktop/src-tauri/src/mac_host.rs`、`crates/linkpulse-player-native/{build_macos.rs,src/sys_macos.rs,native/macos_player.{h,m}}`、`apps/desktop/src-tauri/{tauri.macos.conf.json,Info.plist,Entitlements.mac.plist}`、`scripts/macos/**`、`.github/workflows/build-macos-*.yml` | 严禁碰 `proto/core/stream/host-win/sys_windows/lib.rs/host_bridge.rs/streaming.rs/tray_lifecycle.rs/Cargo.toml/tauri.conf.json/apps/desktop/src/**` |

> **关键设计**：关闭窗口销毁 WebView 仅留托盘/菜单栏常驻 + 单实例唤醒统一由 **轨道 A 的 `tray_lifecycle.rs`** 负责（调用 `host_bridge` 查询状态），因此轨道 B 与轨道 C **完全不需要修改 `apps/desktop/src-tauri/src/lib.rs` 或 `Cargo.toml`**！

---

## 六、配套独立方案索引
- **轨道 A 独立方案（含 Agent Prompt）**：[plan_01_track_a_shared_core_and_lan.md](file:///C:/Users/49292/.gemini/antigravity/brain/6b4fb7ae-0460-4572-bd8f-24562f8b63a1/plan_01_track_a_shared_core_and_lan.md)
- **轨道 B 独立方案 — Windows（含 B1 & B2+B3 Prompt）**：[plan_02_track_b_windows_standalone.md](file:///C:/Users/49292/.gemini/antigravity/brain/6b4fb7ae-0460-4572-bd8f-24562f8b63a1/plan_02_track_b_windows_standalone.md)
- **轨道 C 独立方案 — macOS M1+ / 25+（含 C1 & C2+C3 Prompt）**：[plan_03_track_c_macos_m1_25plus_standalone.md](file:///C:/Users/49292/.gemini/antigravity/brain/6b4fb7ae-0460-4572-bd8f-24562f8b63a1/plan_03_track_c_macos_m1_25plus_standalone.md)
