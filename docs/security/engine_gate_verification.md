# P0 外部引擎安全门禁实证核验报告（Windows / macOS）

> **审计性质**：严格只读静态实证（未启动、重启、注入或终止本机任何运行中的 `LinkPulseService` / `linkpulse-engine.exe` / 第三方进程）。  
> **审计基线**：`feat/linkpulse-v3`（Wave 0 冻结契约 commit `e2b9c5f`）  
> **实查产物**：`C:\Program Files\LinkPulse\core\linkpulse-engine.exe`（`v0.1.0-win-engine`）  
> **对照源码**：`crates/linkpulse-host-win/src/engine_proc.rs`、`crates/linkpulse-host-win/src/host_control.rs`、`crates/linkpulse-host-mac/src/supervisor.rs`、`crates/linkpulse-host-mac/src/host_control.rs`、`crates/linkpulse-core/src/host_control.rs`、`crates/linkpulse-proto/src/tool_perm.rs`

---

## 0. 被检二进制与资产指纹（只读核验记录）

| 核验项 | 实测值（只读哈希与 PE 元数据） |
| :--- | :--- |
| 文件路径 | `C:\Program Files\LinkPulse\core\linkpulse-engine.exe` |
| 文件大小 / 修改时间 | `34,917,376` bytes（`2026-12-26 07:54:34`） |
| **SHA-256** | `5b3a1cc6c809bf6d7c2881e22bdddf06d2991a4dd4fbdd0ac8e8c5b25ed7611b`（与同目录 `SHA256SUMS.txt` 逐字符一致） |
| PE `FileVersion` / `ProductVersion` | `0.1.0` / `0.1.0`（`LinkPulse Headless Streaming Engine`） |
| 嵌入构建 Commit / 平台 | `commit: b25ff49a`、`version: 0.1.0`、`platform: windows` |
| 上游基线声明 (`NOTICE` / PE `LegalCopyright`) | `GPL-3.0-only. Modified from ClassicOldSong/Apollo (v0.4.6) and LizardByte/Sunshine.` |
| 预置应用清单 (`assets/apps.json`) | SHA-256 `695af6643e4ab31307be233bfee506214ae52b350f434ba2fb5df9f4362123a5`；仅含单一 `"Desktop"` 项，且 `"allow-client-commands": false` |
| SudoVDA 驱动包 | `SudoVDA.dll` / `SudoVDA.inf` / `sudovda.cat` / `sudovda.cer` / `nefconc.exe` 原样随包分发，`SHA256SUMS.txt` 校验完整 |

---

## 一、引擎实际暴露接口与 `/launch` / `/resume` 权限校验现状

### 1.1 `v0.1.0-win-engine` 实测暴露端点全表（直接提取自二进制 `.rdata` 路由表）

#### A. 回环控制面 API（`confighttp`，绑定 `http://127.0.0.1:0`，`Authorization: Bearer <LINKPULSE_CORE_TOKEN>`）

二进制实证注册了 **14 条**正则路由，无任何 Web UI 静态文件或 HTML 页面路由：

| 路由正则 | 用途与宿主侧调用现状 (`engine_proc.rs`) | 安全备注 |
| :--- | :--- | :--- |
| `^/api/status$` | `CoreLoopbackClient::get_status`（编码器、虚拟屏、活跃会话、端口与 SPKI） | 需 Bearer 鉴权 |
| `^/api/pin$` | `CoreLoopbackClient::submit_pin`（同账号/兼容 4 位 PIN 提交） | 需 Bearer 鉴权 |
| `^/api/otp$` | `CoreLoopbackClient::issue_otp`（180s 一次性 `{pin, passphrase}`） | 需 Bearer 鉴权 |
| `^/api/clients/list$` | `CoreLoopbackClient::list_clients`（返回 `named_certs`：`uuid`, `name`, `perm`, `always_use_virtual_display`, `connected`, `spki_sha256`, `paired_at`） | 用于读回校验 |
| `^/api/clients/update$` | `CoreLoopbackClient::update_client_permission`（更新 `perm` 位掩码、`allow_client_commands`、`always_use_virtual_display`） | 会话内热更新 `PERM` |
| `^/api/clients/unpair$` | `CoreLoopbackClient::unpair_client`（移除指定 UUID 配对证书） | 撤权核心路径 |
| `^/api/clients/unpair-all$` | 清空所有已配对客户端（当前 Rust 侧未调用） | 高危管理接口，仅限回环 Bearer |
| `^/api/clients/disconnect$` | `CoreLoopbackClient::disconnect_client`（断开指定客户端媒体会话） | 撤权/停服前置步骤 |
| `^/api/apps/close$` | `CoreLoopbackClient::close_apps`（终止运行中的桌面/虚拟屏会话） | 停服前置步骤 |
| `^/api/quit$` | `CoreLoopbackClient::quit`（请求引擎优雅退出） | 停服步骤 |
| `^/api/apps$`、`^/api/config$`、`^/api/logs$`、`^/api/reset-display-device-persistence$` | 上游 Apollo 遗留回环管理路由（当前宿主未调用） | `v0.2` 建议收敛/只读化以缩小回环攻击面 |

#### B. 对外网络媒体控制面（`nvhttp`，HTTP `:48189` + mTLS HTTPS `:48184`）

二进制实证注册了 **8 条**正则路由：

`^/serverinfo$`、`^/pair$`、`^/applist$`、`^/appasset$`、`^/launch$`、`^/resume$`、`^/cancel$`、`^/actions/clipboard$`

#### C. macOS 引擎控制面对照（`crates/linkpulse-host-mac/src/supervisor.rs`）

`LoopbackEngineClient`（`127.0.0.1:<ephemeral_port>` + Bearer）覆盖：
`/internal/health`、`/internal/otp`、`/internal/pin`、`/internal/clients/list`、`/internal/clients/update_permission`、`/internal/clients/revoke`、`/internal/input-mode`（支持热切换 `view_only_enforced` 且在 `host_control.rs:647-676` 中对同步失败采取 **Fail-Closed 停引擎**）、`/internal/display-target`、`/internal/session/disconnect`、`/internal/shutdown`。

### 1.2 `/launch`、`/resume` 及运行时权限校验现状（二进制实证）

在 `linkpulse-engine.exe` 中直接核验到如下权限拒绝与会话热更新日志分支：

| 入口 / 控制消息 | 引擎实际校验的 `crypto::PERM` 位 | 二进制实证日志字符串 |
| :--- | :--- | :--- |
| `GET /launch` | `PERM::launch` (`1 << 26`) | `Permission LaunchApp denied for [...]` |
| `GET /resume` | `PERM::view` (`1 << 25`) | `Permission ViewApp denied for [...]`（返回 `root.resume` / `Permission denied`） |
| `GET /cancel` | `PERM::launch` (`1 << 26`) | `Permission CancelApp denied for [...]` |
| `GET /applist` / `/appasset` | `PERM::list` (`1 << 24`) | `Permission ListApp denied for [...]` / `Permission Get AppAsset denied for [...]` |
| `/actions/clipboard` / 控制包 `IDX_SET_CLIPBOARD` | `PERM::clipboard_read` (`1 << 17`) / `PERM::clipboard_write` (`1 << 16`) | `Permission Read Clipboard denied for [...]` / `Permission Write Clipboard denied for [...]` / `Permission Clipboard Set deined for [...]` |
| 媒体控制包 `FILE_UPLOAD` / `SERVER_CMD` | `PERM::file_upload` (`1 << 18`) / `PERM::server_cmd` (`1 << 20`) | `Permission File Upload deined for [...]` / `Permission Get ServerCommand denied for [...]` / `Permission Exec Server Cmd deined for [...]` |
| `/api/clients/update` 运行中热更新 | 动态刷新活跃会话 `PERM`；撤销 `VIEW` 位即踢断 | `Session: Permission updated for [...]` / `Session: View permission revoked for [...], disconnecting...` |

**核心安全发现（P0 断口根因）**：
1. **`v0.1.0-win-engine` 的 `/launch` 与 `/resume` 仅校验证书是否在引擎本地 `sunshine_state.json` (`named_certs`) 中存在、以及该证书记录的静态 `PERM` 位掩码**。
2. 引擎**不感知** LinkPulse Control Server 的 `SessionGrant`、`/api/v1/sessions/{id}/consume`、`RemoteAuthPolicy`（如 `SameAccountOnly`）或宿主本地 `TrustStore`。
3. 只要某个主控端证书曾被写入引擎 `named_certs` 且带有 `PERM::view | PERM::launch` 位，持有该私钥的任何客户端（包括自制 Moonlight 客户端或被宿主逻辑撤权但未从引擎抹除的设备）均可**绕过 LinkPulse 控制面（Control Server 与 `:48191`）直连 `:48184/launch` 或 `:48184/resume` 建立串流**。

---

## 二、存量配对绕过风险与宿主层闭环防护方案

### 2.1 四类典型绕过与失效场景

| 风险编号 | 攻击/失效路径 | 根因定位 |
| :--- | :--- | :--- |
| **R1 存量配对绕过** | 旧版或此前在 `LanOpen` 阶段已配对写入 `sunshine_state.json` 的主控端，在被控端切换为 `SameAccountOnly` 或退出账号后，仍可直连 `:48184/launch` / `/resume` | 引擎只认本地 `named_certs`，未在启动与策略变更时与 `TrustStore` / 策略对账 |
| **R2 无 Grant 直连** | 已配对主控端跳过 `AuthGate` 与 `/api/v1/sessions/{id}/consume`，直接通过 mTLS 调起 `/launch` 或 `/resume` | `v0.1.0` 引擎无一次性会话票据门禁；且此前 `streaming.rs:1236` 在 Control Server 拒绝时允许回退 LAN |
| **R3 仅观看假生效 / 盲写漂移** | 主控切换仅观看仅关闭本地输入转发（`streaming.rs:869`），或宿主调用 `/api/clients/update` 返回 HTTP 200 但未读回核验实际 `perm` 位（例如 UUID 不匹配、Apollo 第 2 台设备默认 `view|list`、或同账号误授 `full_control()` 打开 `server_cmd`/`file_transfer`） | 缺少「写入后强制读回校验」与最小权限投影约束 |
| **R4 撤权半成功（孤儿信任）** | 宿主调用 `revoke_client` 时，若 `TrustStore` 已删记录但引擎 `/api/clients/unpair` 因管道超时、服务暂不可达或引擎异常失败，未触发隔离，已撤权设备仍可继续回连 `:48184` | 此前 `apps/desktop/src-tauri/src/lib.rs:265` 未做 `TrustStore` 同步清理与撤权失败 Fail-Closed 隔离 |

### 2.2 宿主层「写权限 + 读回校验 + 撤权失败强制隔离引擎」闭环架构

在不修改已发布 `v0.1.0-win-engine` 外部二进制的前提下，依托 Wave 0 已冻结的 `HostControlContract::{verify_client_permission, isolate_engine}`（`crates/linkpulse-core/src/host_control.rs:112-129`）与 `SessionPermission::to_media_permission()`（`crates/linkpulse-proto/src/tool_perm.rs:130-147`）建立三段式硬闭环：

```mermaid
flowchart TD
    A["配对提权 / 会话起流 / 仅观看热切换"] --> B["权限最小化投影\nSessionPermission::to_media_permission()\n强制关闭 server_cmd / file_transfer / engine clipboard"]
    B --> C["写入引擎权限\nhost_control.update_client_permission(uuid, expected, vdisp)"]
    C --> D["强制读回校验\nhost_control.verify_client_permission(uuid, expected)\n查询 /api/clients/list 逐位核对 perm"]
    D -->|"匹配一致"| E["放行起流 / 确认模式切换生效"]
    D -->|"不匹配或读回失败"| F["Fail-Closed 拒绝放行\n已起流则立即 disconnect + 上报明确错误"]

    G["用户或策略触发 revoke_client(spki/uuid)"] --> H["1. 同步删除 TrustStore 信任项\n并作废关联会话 Grant"]
    H --> I["2. 断开媒体连接 + 调用引擎 unpair\n并读回 /api/clients/list 确认条目已彻底消失"]
    I -->|"确认已移除"| J["撤权成功闭环"]
    I -->|"任意一步失败或条目残留"| K["3. 强制执行 host_control.isolate_engine(reason)\ndisconnect_session(None) + set_allow_remote(false)\n彻底终止引擎进程关闭 :48184/:48189 并告警"]
```

#### 关键落地约束：
1. **媒体面与工具面权限彻底解耦**：任何配对（含同账号静默配对）写入引擎时一律只使用 `SessionPermission::control_only().to_media_permission()` 或 `SessionPermission::view_only().to_media_permission()`，严禁对引擎开启 `server_cmd`、`file_transfer` 与引擎侧 `clipboard`；所有文件/终端/端口映射/剪贴板工具均收敛在普通用户权限 `:48191` 宿主总线并执行 `requested ∩ trust_cap ∩ grant_scope` 交集鉴权。
2. **写入必读回（No Blind Write）**：每次 `update_client_permission`（起流前、配对后、运行中仅观看热切）必须紧跟 `verify_client_permission(uuid, expected)` 读回 `/api/clients/list`（Windows）或 `/internal/clients/list`（macOS）确认 `actual == expected`；任一环节失败即 **Fail-Closed**，绝不退化为“仅主控前端静默拦截输入”。
3. **撤权原子化 + 失败即隔离（Fail-Closed Isolation）**：`revoke_client` 必须先清理 `TrustStore` 与本地会话授权，再执行引擎断开与 `unpair`；**只要引擎侧断开/撤权返回错误或读回仍见目标证书，立即调用 `host_control.isolate_engine(reason)` 断开全部连接并停止引擎进程**（关闭 `:48184/:48189` 监听套接字），绝不把已撤权证书留在存活引擎内。
4. **存量配对对账与静息停泊（Parking）**：引擎启动就绪（`LINKPULSE_CORE_READY`）与 `RemoteAuthPolicy` 切换时，宿主应拉取 `list_clients()` 与 `TrustStore::list_controllers()` 对账：
   - 不在 `TrustStore` 内的存量/孤儿 `named_certs` 立即执行 `unpair`（失败则 `isolate_engine`）；
   - 在严格无 Grant 禁止直连策略下，非活跃会话期将存量客户端 `perm` 停泊为 `SessionPermission::deny_all().to_media_permission()`（`perm = 0`，清除 `VIEW`/`LAUNCH` 位——二进制实证 `/launch` 将触发 `Permission LaunchApp denied`，`/resume` 将触发 `Permission ViewApp denied`），仅在控制面核验 `SessionGrant` / `AuthGate` 通过后按授权范围临时放行并读回核验，会话结束或超时后立即回收归零。

---

## 三、`v0.1.0-win-engine` 环境变量 Token 现状与 `v0.2` 升级清单

### 3.1 现状对照实证（Windows `v0.1.0` vs macOS 加固监督器）

| 维度 | Windows `v0.1.0-win-engine` + `engine_proc.rs`（现状） | macOS `crates/linkpulse-host-mac/src/supervisor.rs`（加固参考实现） |
| :--- | :--- | :--- |
| **Token 注入方式** | 仅支持环境变量 `LINKPULSE_CORE_TOKEN`：`spawn_engine_direct` (`engine_proc.rs:2211`) 与 `spawn_engine_session_0_handles` (`engine_proc.rs:2514`) 均写入进程环境块 | 主路径移除 `LINKPULSE_CORE_TOKEN` 环境变量 (`supervisor.rs:647`)，改由**私有匿名 `stdin` 管道** (`LINKPULSE_CORE_TOKEN=<64hex>\n`) + **临时 `0600` 凭据文件** (`LINKPULSE_CORE_TOKEN_FILE`) 双通道注入，就绪后立即覆零并删除文件 (`supervisor.rs:719`) |
| **二进制支持证据** | `linkpulse-engine.exe`（`commit b25ff49a`）明确包含 `LINKPULSE_CORE_TOKEN environment variable is missing or shorter than 32 characters; refusing to start`；**零引用** `LINKPULSE_CORE_TOKEN_FILE` / `LINKPULSE_PARENT_PID` / `stdin` Token 解析 | `ProcessEngineSpawner` 自动探测 `/internal/health`，仅当旧版引擎返回 `401/403` 或提前退出且未设置 `LINKPULSE_MAC_ENGINE_STRICT_TOKEN_TRANSPORT=1` 时才降级一次并记录告警 (`supervisor.rs:744-815`) |
| **孤儿进程回收** | Session 0 服务模式绑定 `JobObject(KILL_ON_JOB_CLOSE)` (`engine_proc.rs:2489`)；但直启开发模式 `spawn_engine_direct` 使用 `Stdio::null()` 且无父进程存活监测 | 保持 `ChildStdin` 写端常开作为内核级父进程退出 EOF 探针，同时传 `LINKPULSE_PARENT_PID` |
| **安全暴露评估** | Session 0 SYSTEM 令牌下普通用户无法读其 PEB 环境块；但在**普通用户直启 / dev-fallback 模式**下，同用户任意本地进程可通过 `NtQueryInformationProcess` + `ReadProcessMemory` 读取 PEB 环境块中的 `LINKPULSE_CORE_TOKEN`，进而冒用回环 `127.0.0.1` Bearer API | `ps eww` / `KERN_PROCARGS2` / 环境块中完全无 Token 暴露 |

### 3.2 `v0.2-win-engine` 必须补齐的 `stdin` / `token-file` 与控制面升级清单

1. **引擎侧 Token 读取优先级改造（`linkpulse-engine-win` `v0.2`）**：
   - **P1（首选）**：从继承的匿名 `stdin` 管道读取首行 `LINKPULSE_CORE_TOKEN=<64-char-hex>\n`（设置读取超时如 `5s`，读入后立即清理行缓冲），并启动后台线程监控 `stdin` EOF —— 一旦父进程异常退出/管道关闭即主动断开会话并退出。
   - **P2（备选）**：若 `stdin` 为 `NUL`（兼容非管道启动），读取环境变量 `LINKPULSE_CORE_TOKEN_FILE` 指向的受限 DACL 临时文件，读入校验长度 `>= 32` 后立即在引擎侧覆零并尝试删除，并拒绝全局可读路径。
   - **P3（废弃兼容）**：仅在未开启 `--strict-token-transport` / `LINKPULSE_WIN_ENGINE_STRICT_TOKEN_TRANSPORT=1` 时兼容读取环境变量 `LINKPULSE_CORE_TOKEN`，启动日志输出 `DEPRECATION` 警告，并在读取后立即调用 `SetEnvironmentVariableW(L"LINKPULSE_CORE_TOKEN", NULL)` 擦除本进程环境副本。
2. **宿主侧监督器改造（`crates/linkpulse-host-win/src/engine_proc.rs`）**：
   - `spawn_engine_session_0_handles` 与 `spawn_engine_direct` 均创建匿名 `stdin` 管道（仅读端可继承 `HANDLE_FLAG_INHERIT`，写端不可继承），设置 `STARTUPINFOW.hStdInput`，在进程恢复运行后写入 `LINKPULSE_CORE_TOKEN=<hex>\n` 并**在 `RunningEngine` 内长期持有写端句柄**直至停机；
   - 同步提供临时 Token 文件备选通道（路径位于 `%ProgramData%\LinkPulse\engine\.core-token-<uuid>.secret`，严格显式 DACL：服务模式仅 `SYSTEM + Administrators`，开发模式仅当前用户 SID），在收到 `LINKPULSE_CORE_READY` 或 `Drop` 时覆零并删除；
   - 默认不再将 `ENV_CORE_TOKEN` 写入 `build_unicode_environment_block` / `Command::env`；参照 `supervisor.rs` 实现单次旧版 `v0.1.0` 探测回退 + `LINKPULSE_WIN_ENGINE_STRICT_TOKEN_TRANSPORT=1` 严格禁止回退开关。
3. **引擎侧 `v0.2` 会话门禁与回环收敛增强**：
   - 在 `/api/status` 返回 `engine_contract_version` 与 `token_transport`（`"stdin" | "token_file" | "env_legacy"`）字段，供 `LinkPulseService` 与桌面端诊断审计；
   - 收敛或禁用未使用的遗留回环路由（`/api/config`、`/api/apps`、`/api/clients/unpair-all`）；
   - 在 `nvhttp` `/launch` 与 `/resume` 增加可选的短时一次性会话票据（由宿主经回环 `/api/session/authorize` 下发，TTL 30–60s，绑定 `client_spki` 与有效 `perm`），将无 Grant 拦截下沉至引擎原生层，形成「宿主层 + 引擎原生层」双保险。

---

## 四、发布硬门禁：5 项必须通过的运行态实测用例（Release Hard-Gate Matrix）

> **发布红线**：在具备真实 `LinkPulseService` + `linkpulse-engine.exe`（Windows）及 `linkpulse-mac-engine`（macOS）的独立测试机上，以下 **5 项运行态端到端用例必须 100% PASS** 并留存抓包/日志证据，任一失败即阻断发版（严禁以单测 Mock 替代发布前真机门禁）。

| 用例编号 | 门禁场景 | 前置条件与操作步骤 | 必须满足的运行态断言（PASS 标准） | 阻断条件（FAIL） |
| :--- | :--- | :--- | :--- | :--- |
| **RG-01** | **存量配对绕过拦截** | 1. 主控 A 在 `LanOpen` 模式下完成与被控 B 的配对（确认 `sunshine_state.json` 已写入 A 证书）。<br>2. 将被控 B 切换为 `SameAccountOnly`（或从 `TrustStore` 删除 A，模拟存量残留证书）。<br>3. 主控 A（或独立 Moonlight CLI 使用 A 的 `client_cert.pem` + `client_key.pem`）直接发起 HTTPS mTLS `GET https://<B>:48184/launch` 与 `/resume`。 | 1. 宿主对账逻辑已将 A 从引擎 `unpair` 或将 `perm` 停泊为 `0`（读回 `/api/clients/list` 确认）。<br>2. 直连 `/launch` 与 `/resume` 均被引擎拒绝（mTLS 握手拒绝或返回 `Permission LaunchApp denied` / `Permission ViewApp denied`），**0 视频帧出流**。<br>3. 审计日志明确记录策略对账与拦截原因。 | 主控 A 仍能经 `:48184` 拉起桌面画面或恢复既有会话。 |
| **RG-02** | **无 Grant 直连拒绝** | 1. 在开启账号鉴权 / `SameAccountOnly` 策略下，主控 A 使用伪造、过期、已消费或缺失的 `SessionGrant`（或绕过 Control Server 直接尝试发起远控）。<br>2. 分别验证桌面主控端入口（`streaming.rs`）与直拨引擎端口 `:48184/launch`。 | 1. Control Server 返回 `401/403/409` 时，主控端**立即中止连接且绝不回退直连 LAN**（日志无 LAN fallback）。<br>2. 服务端 `/api/v1/sessions/{id}/consume` 对同一 Grant 的二次消费返回明确拒绝。<br>3. 未经宿主授权窗口放行的直拨 `:48184/launch` 无法启动会话。 | 服务端明确拒绝后仍自动回退 LAN 起流，或同一 Grant 可被重放消费。 |
| **RG-03** | **仅观看内核态生效与热切读回校验** | 1. 主控 A 以「仅观看」建立会话；随后在会话内执行「仅观看 ↔ 完整控制」切换；再测试故障注入（使 `/api/clients/update` 返回失败或写入不匹配）。<br>2. 在仅观看态下，尝试通过修改后的主控/直接 FFI 发送 `LiSendMouseMoveEvent`、`LiSendKeyboardEvent2`、`SendSAS` 以及 `/actions/clipboard`。 | 1. 起流前与每次热切均执行 `update_client_permission` + `verify_client_permission` 读回核验；读回 `/api/clients/list` 确认 `input_* = false`、`clipboard_* = false`、`file_transfer = false`、`server_cmd = false`。<br>2. 被控端真实桌面无光标移动、无按键注入、剪贴板读写返回拒绝（内核/引擎态阻断，非仅主控前端拦截）。<br>3. 注入写权限或读回校验失败时，系统 Fail-Closed 拒绝放行或断开会话并向 UI 报错。 | 仅主控本地拦截而引擎仍接受外部 FFI 键鼠输入；或读回失败仍提示“已切换仅观看”。 |
| **RG-04** | **撤权原子闭环与撤权失败 Fail-Closed 隔离** | 1. **正常路径**：主控 A 正在串流控制被控 B，在被控 B 点击撤销 A 权限；验证当前会话断开及 A 重连行为。<br>2. **故障注入路径**：阻断回环控制面或模拟 `/api/clients/unpair` 返回错误/超时，再次对 A 执行 `revoke_client`。 | 1. **正常路径**：`TrustStore` 同步移除 A、关联会话取消、当前视频流在 2s 内中断、读回 `/api/clients/list` 不含 A、A 重连被拒。<br>2. **故障注入路径**：引擎撤权失败后，宿主**立即触发 `host_control.isolate_engine(...)`** —— 断开全部会话、停止并回收 `linkpulse-engine.exe` / `linkpulse-mac-engine` 进程（确认 `:48184` 与 `:48189` 端口关闭），并向用户返回明确错误提示，A 无法继续重连。 | 撤权失败后引擎继续监听 `:48184` 放行已撤权设备，或 `TrustStore` 与引擎状态不一致却返回“撤权成功”。 |
| **RG-05** | **引擎异常崩溃/重启后安全态与隔离态保持** | 1. **运行中崩溃**：在仅观看会话运行期间强制终止独立测试机上的引擎进程（模拟引擎崩溃），观察 `EngineProcessManager` watchdog / `MacHostController` 恢复行为。<br>2. **隔离态自检**：在触发 RG-04 故障隔离（`allow_remote = false`）或关闭「允许本机被远程」后等待 ≥3 个 watchdog 周期。 | 1. 运行中崩溃触发主控三信号断流提示，watchdog 按指数退避（`3s -> 6s -> 12s -> 24s -> 30s`）拉起新引擎并生成**全新 256-bit `LINKPULSE_CORE_TOKEN`**（旧 Token 立即 401 失效）；新引擎就绪后重新执行存量配对与权限对账，绝不出现权限回升（如仅观看误升完整控制或开启 `server_cmd`）。<br>2. 处于隔离态或 `allow_remote = false` 时，watchdog 严格保持 `Disabled`，**绝不自动重新拉起引擎**；关闭服务/主进程时零僵尸引擎进程残留。 | 重启后复用旧 Token、权限回滚为 `full_control`、或隔离/关闭后被 watchdog 自动复活监听端口。 |
