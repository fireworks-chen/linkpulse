# 轨道 A 独立实施方案：共享核心、冻结契约与 LAN-First 零账号闭环（Plan 01）

- **所属分支**：`feat/track-a-core-lan`（其中 **Step A1 / Wave 0** 优先合入 `main` 解锁 Win / Mac 轨道并行）
- **核心使命**：建立零冲突冻结接口契约；彻底解除强登录墙实现「拔掉外网网线也能 3 秒配对直连」；修复全部 P0 安全与遥测缺陷；干净预留「同账号才能远程」与未来 P2P 钩子；统一关闭主窗口销毁 WebView 的托盘/菜单栏生命周期。

---

## 一、独占文件边界（严禁越界）

- **独占修改**：
  - `crates/linkpulse-proto/**`
  - `crates/linkpulse-core/**`
  - `crates/linkpulse-stream/**`
  - `crates/linkpulse-ffi/**`
  - `crates/linkpulse-player-native/{build.rs,Cargo.toml,src/{lib,annexb,geometry,keymap}.rs}`
  - `apps/desktop/src-tauri/{Cargo.toml,src/{lib,host_bridge,streaming,tray_lifecycle}.rs}`
  - `apps/desktop/src/**`
- **仅在 Wave 0 创建极薄占位骨架，之后绝不再碰**：
  - `apps/desktop/src-tauri/src/{win_host.rs,mac_host.rs}`（仅保留 `create_host_controller` 签名）
  - `crates/linkpulse-player-native/{build_macos.rs,build_windows.rs,src/sys_windows/mod.rs}`

---

## 二、分步实施规格

### Step A1 — Wave 0 冻结契约与零冲突骨架（~1 天，先合入 `main`）
1. **`crates/linkpulse-proto/src/` 新增 4 个模块**：
   - `permission.rs`：`PermissionPreset` (`FullControl | ViewOnly | Custom`)、`LinkPulsePermission` 及精确的 Apollo `crypto::PERM` 双向位映射（`to_apollo_bits()` / `from_apollo_bits()`）。
   - `host_contract.rs`：`HOST_CONTRACT_VERSION = 1`、`HostSupportLevel`、`VirtualDisplayCapability`、`AudioCaptureMode`、`HostDegradationCode`、`PermissionKind`、`HostCapabilities`（含真实 `stream_http_port` / `stream_https_port` / `lan_ctrl_port`，默认 `48189 / 48184 / 48191`）、`HostRuntimeStatus`、`EngineOtpTicket`、`PairedEngineClient`。
   - `auth_policy.rs`：`RemoteAuthPolicy`（`LanLocalTrust` 默认 | `SameAccountPreferred` | `SameAccountRequired` 预留）与 `AccountTrustAssertion`（由 `server/` 签发）。
   - `lan_pair.rs`：`LanHostBanner`、`LanPairRequest`、`LanPairStatusResponse`、`LanRedeemRequest`、`EncryptedOtpEnvelope`。
2. **`crates/linkpulse-core/src/` 新增与升级**：
   - `host_control.rs`：冻结 `#[async_trait] pub trait HostControlContract: Send + Sync`（12 个方法与 JSON-RPC 2.0 `host.*` 严格 1:1 映射）+ `NoopHostControl`；
   - `trust_store.rs`：`compute_spki_sha256_id()`（`"spki-<64hex>"`）、`TrustedHostRecord`、`TrustedControllerRecord`、`TrustOrigin` (`LanInteractive | LanOtpQr | SameAccount`)、`SecretVault` trait（默认文件回退，供 Win DPAPI / Mac Keychain 注入）；
   - `transport.rs`：升级为 `PreparedRoute` + RAII `RouteLease`（含 `dial_host`、`stream_http_port`、`stream_https_port`、`lan_ctrl_port`、`kind: RouteKind`、`is_remote`、`mtu_packet_size`、`lease`）；
   - `auth_policy.rs`：`AuthGate::evaluate_pair / evaluate_session` 与可选 `Option<Arc<dyn AccountDirectoryProvider>>` 挂载点（完全兼容既有 `server/`）。
3. **跨平台解耦骨架**：
   - `apps/desktop/src-tauri/src/host_bridge.rs`：`#[cfg(target_os = "windows")]` 调 `win_host::create_host_controller`，`#[cfg(target_os = "macos")]` 调 `mac_host::create_host_controller`，其余返回 `NoopHostControl`；
   - `apps/desktop/src-tauri/Cargo.toml`：加 `tauri-plugin-single-instance`（桌面端）、Win 条件依赖 `linkpulse-host-win`、Mac 条件依赖 `linkpulse-host-mac`；
   - `crates/linkpulse-player-native/src/lib.rs`：扩展 `PlayerControlEvent`（补 `ToggleViewOnly(bool)`、`SendCtrlAltDel`）、`NativeVideoCodec::Av1`、`rendered_frame_count() -> Option<u64>`；挂载 `#[cfg(target_os = "windows")] pub mod sys_windows;`（目录模块 `src/sys_windows/mod.rs` 占位）；`build.rs` 拆为调用 `build_macos.rs` / `build_windows.rs`（预留 Win/Mac 各自加编译指令零冲突）。

### Step A2 — `linkpulse-stream` P0 安全修复与协议对齐（~1.5 天）
1. **修复 P0 证书固定漏洞（`apollo_http.rs`）**：
   - 彻底移除运行时无条件 `.danger_accept_invalid_certs(true)`；
   - 实现 `rustls` 自定义 `SpkiPinVerifier`，校验服务端证书公钥 `spki-sha256` 严格等于 `TrustStore` 固定的指纹（仅首次配对阶段在校验完 SAS/QR 指纹 `fp` 前显式放行并落盘固定）。
2. **补齐 Apollo 深度协议扩展（`apollo_http.rs`）**：
   - 新增 `pair_with_otp(pin, passphrase, expected_host_spki)`（支持 `otpauth = SHA256(pin + salt + passphrase)`）；
   - `/serverinfo` 解析 `<Permission>`、`<VirtualDisplayCapable>`、`<VirtualDisplayDriverReady>`、`<currentgameuuid>`；
   - `/launch` 与 `/resume` 支持 `scaleFactor`、`appuuid`、小数刷新率 `fps * 1000`；
   - 新增 mTLS `get_clipboard()` / `set_clipboard(text)`（`/actions/clipboard?type=text`）。
3. **补齐移动端输入 FFI（`linkpulse-stream/src/ffi.rs`）**：
   - 绑定 `LiSendTouchEvent`、`LiSendPenEvent`、`LiSendControllerArrivalEvent`、`LiSendMultiControllerEvent`。

### Step A3 — `linkpulse-core` LAN-First 零账号引擎与局域网配对服务（~2 天）
1. **扩展局域网发现（`discovery.rs`）**：
   - 升级 `_linkpulse._udp.local.` TXT 字段：`v/id/name/os/arch/role/hp/sp/cp/pp/ar/vdisp/codecs/fp/mac/pol/ah`；
   - 抽象 `LanBrowserBackend` trait（桌面 `mdns-sd`、为未来 iOS `NWBrowser` / Android `NsdManager` 留口），新增 `DeviceRole::ControllerOnly`（纯主控不广播）；
   - 增加轻量 UDP `255.255.255.255` 广播发现兜底（应对禁 mDNS 组播的路由器）。
2. **三源合并 `DeviceRegistry`（`engine.rs`）**：
   - 设备列表改为 `LocalTrustedStore ∪ LanDiscovery ∪ Option<AccountDirectory>` 并集，彻底解除未登录阻塞；
   - 离线已信任设备保留缓存 MAC，**无需 Control Server 即可局域网直发 102 字节 WOL 魔术包**；
   - 未登录时完全不连 WS；未来登录或切至 `SameAccountRequired` 时自动挂载既有 `ControlClient` + `server/`。
3. **内置轻量局域网配对服务（`lan_pair.rs`，监听 `48191`）**：
   - 速率限制：最多 3 条并发待审请求、60s 自动过期、错误限 3 次冷却；
   - **轨道 A（一键确认 + 6 位 SAS）**：`POST /lp/v1/pair/request` → 双方独立计算 `SAS = Decimal6(SHA-256("LP-SAS-v1" || client_spki || host_spki || client_nonce || host_nonce))` → 被控端弹窗确认；
   - **轨道 B（扫码 / 6 位信任码）**：生成 180s 有效 6 位码与 `linkpulse://pair?...` 二维码，`POST /lp/v1/pair/redeem` 校验；
   - **安全传输与自动提权**：通过后调用 `HostControlContract::issue_engine_otp()`，用客户端公钥 **RSA-OAEP 加密**返回 OTP 信封；配对完成立即调用 `HostControlContract::update_client_permission()` 覆盖 Apollo 第 2 台设备 `PERM::_default` 陷阱。

### Step A4 — 桌面通用壳、P0 实流缺陷修复与零登录墙 UI（~2 天）
1. **修复 `streaming.rs` P0 缺陷**：
   - 改走 `engine.prepare_route()` + LAN 配对（零账号直连），固定验证被控 `server_spki_sha256`；
   - `on_input` 闭包加 `AtomicBool` `view_only` 硬门控，接通 `ToggleViewOnly` / `SendCtrlAltDel`（调 `host_control.send_sas()`）；
   - **修复伪造遥测**：未测得 RTT 传 `0`（UI 显示 `--ms` 而非假 `1ms`），FPS 改读 `player.rendered_frame_count()` 真实渲染帧增量（断流归 0）；
   - 按主机真实 `capabilities` 动态协商编码器与 `scaleFactor`（不再硬编码 `Hevc` 与假定宽度）；仅观看断开不强杀宿主会话。
2. **统一托盘/菜单栏与极致省内存生命周期（`tray_lifecycle.rs` + `lib.rs`）**：
   - `--minimized` 启动跳过创建主 `WebviewWindow`；
   - 点击主窗 `×` 时**放行真实销毁 WebView**（释放 180–320 MB WebView2/WebKit 内存与全部 GPU 占用），由 `RunEvent::ExitRequested` (`code.is_none()`) 调用 `api.prevent_exit()` 保持 Rust 核心与系统托盘/菜单栏常驻；
   - 接入 `tauri-plugin-single-instance` 二次双击自动重建窗口并置顶；
   - 所有 Tauri Command 统一走 `HostControlContract`（`get_host_status`、`recheck_host`、`list_trusted_clients`、`update_client_permission`、`revoke_client`、`respond_lan_pair`、`create_lan_pair_code`、`redeem_lan_pair_code`、`open_permission_settings`）。
3. **零登录墙 Apple 蓝白 UI（`apps/desktop/src/**`）**：
   - 首次打开直达「我的设备」，区分「已信任设备」与「局域网附近设备」；
   - 新增简洁的被控端「局域网配对确认弹窗（含 6 位核验码 + 允许控制/仅观看/拒绝）」与「添加手机/新设备（二维码 + 6 位信任码）」弹窗；
   - 「偏好设置」展示通用本机被控状态（覆盖 Win SudoVDA 与 Mac 权限/降级引导按钮）及「已信任设备三档权限管理」；
   - 侧栏底部保留低调的「登录瞬连账号（跨网同步 · 可选）」入口，不打扰纯局域网使用。

---

## 三、验收命令清单

```powershell
cargo test -p linkpulse-proto --all-targets
cargo test -p linkpulse-core --all-targets
cargo test -p linkpulse-stream --all-targets
cargo test -p linkpulse-player-native --all-targets
cargo test -p linkpulse-server --all-targets
pnpm typecheck:desktop
pnpm build:desktop
cargo check -p linkpulse-desktop --all-targets
```

必过核心单测：`spki_pin_rejects_mismatched_cert`、`lan_discovery_merges_without_account_login`、`lan_sas_pair_and_rsa_oaep_otp_roundtrip`、`lan_qr_code_redeem_rate_limit_and_perm_promotion`、`auth_policy_same_account_required_blocks_unauthenticated_lan`、`streaming_view_only_blocks_all_input`。

---

## 四、可直接复制的「轨道 A 编码 Agent」启动 Prompt

```text
你是 LinkPulse（瞬连）轨道 A（共享契约、LAN-First 与账号预留核心）的专属编码工程师。
仓库路径：c:\Users\49292\Documents\github\linkpulse（请切独立分支 feat/track-a-core-lan）。
请先阅读 docs/architecture.md、docs/protocol.md 与本对话产出的 plan_00_parallel_orchestration_and_contracts.md、plan_01_track_a_shared_core_and_lan.md。

【不可逾越红线与文件所有权】
- 协议 GPL-3.0-or-later；严禁在 WebView 内播放远程视频流；严禁替换 moonlight-common-c 定制 ENet；锁定 Apple 浅色蓝白克制视觉。
- 允许修改：crates/linkpulse-proto/**、crates/linkpulse-core/**、crates/linkpulse-stream/**、crates/linkpulse-ffi/**、crates/linkpulse-player-native/{build.rs,Cargo.toml,src/{lib,annexb,geometry,keymap}.rs}、apps/desktop/src-tauri/{Cargo.toml,src/{lib,host_bridge,streaming,tray_lifecycle}.rs}、apps/desktop/src/**。
- 仅在 Wave 0 创建/对齐 apps/desktop/src-tauri/src/{win_host.rs,mac_host.rs}、crates/linkpulse-player-native/{build_macos.rs,build_windows.rs,src/sys_windows/mod.rs} 的极薄占位骨架使全工作区可编译，之后绝不再改动这些平台专属实现文件（留给轨道 B/C 并行开发）。

【严格按顺序交付】
1. Wave 0（独立 Commit，优先可合并）：落地 HOST_CONTRACT_VERSION = 1 冻结契约（permission.rs / host_contract.rs / auth_policy.rs / lan_pair.rs / host_control.rs / trust_store.rs / PreparedRoute+RouteLease / host_bridge.rs / sys_windows/mod.rs 占位 / build.rs 平台分发），统一默认端口 48189/48184/48191/48210。
2. Step A2：修复 apollo_http.rs 证书固定（rustls SpkiPinVerifier 替换无条件 danger_accept_invalid_certs），补齐 pair_with_otp、/serverinfo 扩展字段、/launch scaleFactor+appuuid+小数帧率、/actions/clipboard 及 ffi.rs 触控/手写笔/手柄绑定。
3. Step A3：重构 discovery.rs（扩展 mDNS TXT + LanBrowserBackend + DeviceRole::ControllerOnly + UDP 广播兜底）与 engine.rs（LocalTrustedStore ∪ LanDiscovery ∪ Option<AccountDirectory> 三源合并、无账号离线直发 WOL、内置 48191 局域网配对服务含 SAS 弹窗 + 6位码/QR + RSA-OAEP 加密 OTP + 配对后调用 update_client_permission 提权、RemoteAuthPolicy::LanLocalTrust 默认且预留 SameAccountRequired 验签门禁）。
4. Step A4：修复 streaming.rs（PreparedRoute + 证书固定 + view_only 硬门控 + 真实 RTT/FPS 遥测 + 动态能力协商）、落地 tray_lifecycle.rs（关闭窗口销毁 WebView 保活托盘/菜单栏 + tauri-plugin-single-instance）、更新 apps/desktop/src/** 为零登录墙直达设备页（含 SAS 确认弹窗、扫码/6位码、三档权限管理、通用宿主状态引导与可选账号入口）。

完成后运行全部 cargo test、pnpm typecheck:desktop、pnpm build:desktop 与 cargo check -p linkpulse-desktop --all-targets，全绿后汇报。
```
