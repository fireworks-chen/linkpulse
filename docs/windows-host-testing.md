# Windows 11 被控端（Apollo + `linkpulse-host`）实机联调指南

本指南帮助你用最短步骤在 **Windows 11 被控机** 上部署 Apollo（Sunshine 分支 + 内置已签名 SudoVDA 虚拟显示器驱动）与 `linkpulse-host` 守护进程，实现从 **Mac 版瞬连（LinkPulse）点击「进入桌面」零 PIN 码无感秒连**。

---

## 0. 联调拓扑与前提条件

- **同一局域网（LAN）**：Windows 11 被控机与 Mac 主控机处于同一局域网（有线千兆/2.5G 或 Wi-Fi 6E/7 最佳）。
- **Control Server 已启动**：确保 `linkpulse-server` 已在 Mac、NAS 或局域网某台机器上监听（例如 `http://192.168.1.10:8787`），可用浏览器打开 `http://<服务器IP>:8787/health` 返回 `{"status":"ok",...}` 确认连通。
- **GPU 驱动**：Windows 11 建议更新至最新 NVIDIA / AMD / Intel 驱动，以获得 4K 120Hz HEVC / AV1 低延迟硬编体验。

---

## 1. 在 Windows 11 上安装与初始化 Apollo

1. **下载安装 Apollo**
   - 从 Apollo 官方 GitHub Releases（`ClassicOldSong/Apollo`）下载最新 Windows 安装包（如 `Apollo-x.x.x-windows-installer.exe`）。
   - 安装过程中**保持勾选内置已签名 SudoVDA 虚拟显示器驱动**与系统服务自启（默认安装路径通常为 `C:\Program Files\Apollo`）。
2. **完成首次 Web UI 管理员初始化**
   - 启动 Apollo 后，在 Windows 本机浏览器打开：
     `https://localhost:47990`
   - 浏览器会提示自签名证书风险，选择「高级 → 继续访问 localhost」。
   - 创建一组 **Apollo Web UI 管理员用户名与密码**（例如 `admin` / 你的密码），后续 `linkpulse-host` 将用它调用本机 `https://127.0.0.1:47990/api/pin` 完成零 PIN 自动配对。
3. **检查 SudoVDA 虚拟显示器设置（推荐）**
   - 在 Apollo Web UI 中打开 **Configuration → Audio/Video**：
     - 确认已识别到 SudoVDA 虚拟显示器驱动；
     - 如希望 MacBook 连接时自动按主控端 Retina 分辨率/刷新率拉起独立虚拟屏（或被控机无外接显示器/熄屏办公），可在 **Applications → Desktop** 中勾选 **Always use Virtual Display**（或按需开启 Headless 模式）。
4. **确认 Windows 防火墙放行端口**
   - Apollo 安装器通常会自动添加规则；如连接超时，请确认「专用网络」放行：
     - TCP `47984`（GameStream HTTPS mTLS）、`47989`（GameStream HTTP `/serverinfo`）、`47990`（仅本机回环使用）
     - UDP `47998–48010`（音视频流与输入控制通道）

---

## 2. 在 Windows 上构建或运行 `linkpulse-host`

### 方式 A：源码构建（需 Rust 1.80+ 与 MSVC 工具链）

在 Windows PowerShell 中进入仓库根目录：

```powershell
cargo build --release -p linkpulse-host-win --bin linkpulse-host
```

编译产物位于：`target\release\linkpulse-host.exe`（可直接复制到任意目录运行）。

### 方式 B：先运行 `--doctor` 环境自检

在启动守护进程前，建议执行一次自检，确认 Apollo 端口、配置路径、本机 IP/MAC 与 Control Server 连通性：

```powershell
.\target\release\linkpulse-host.exe --doctor `
  --server http://192.168.1.10:8787 `
  --apollo-user admin `
  --apollo-pass "你的Apollo密码"
```

正常输出会显示：
- `Apollo 状态: [OK]`（HTTP `47989` `/serverinfo`、HTTPS `47984`、WebUI `47990` 均为 `[OK]`）
- `SudoVDA 虚拟显示器指引`
- `局域网 IPv4` 与 `网卡 MAC (WOL)`
- `Control Server 连通性: [OK]`

---

## 3. 首次启动并绑定账号（之后零参数运行）

使用与 Mac 端相同的 LinkPulse 账号启动 `linkpulse-host`（如果该账号尚未注册，追加 `--register` 即可）：

```powershell
.\target\release\linkpulse-host.exe `
  --server http://192.168.1.10:8787 `
  --account you@example.com `
  --password "你的LinkPulse密码" `
  --name "主力工作站" `
  --apollo-user admin `
  --apollo-pass "你的Apollo密码"
```

> **提示**：
> - 首次运行成功后，LinkPulse JWT 会保存在 `%APPDATA%\LinkPulse\host\linkpulse_state.json`，设备名与 Apollo 凭据会保存在 `%APPDATA%\LinkPulse\host\host_config.json`。
> - **后续启动无需任何参数**，直接双击或执行 `.\linkpulse-host.exe` 即可自动上线！
> - 如希望 `linkpulse-host` 在 Apollo 未运行时自动拉起并守护进程，可追加 `--manage-apollo`（也会自动记住）。
> - 支持通过环境变量覆盖：`LINKPULSE_SERVER_URL`、`LINKPULSE_APOLLO_USER`、`LINKPULSE_APOLLO_PASS`、`LINKPULSE_APOLLO_BIN`、`LINKPULSE_APOLLO_CONFIG_DIR`。

看到控制台输出 `LinkPulse Windows Host Daemon 已启动` 且日志显示 `Control Server signaling connected and host is online` 即表示已上线就绪。

---

## 4. 从 Mac LinkPulse 桌面端零 PIN 秒连测试

1. 在 Mac 上打开 **瞬连 LinkPulse**，连接同一个 Control Server（如 `http://192.168.1.10:8787`），登录同一个账号（`you@example.com`）。
2. 设备列表中会自动出现 **「主力工作站」**，状态为绿色在线，并显示实测局域网延迟（如 `3ms · 局域网直连`）。
3. 点击 **「进入桌面」**：
   - Mac 端自动向 Control Server 申请一次性会话并向 Apollo 发起配对；
   - Control Server 通过加密 WebSocket 将一次性配对 PIN 下发给 Windows 端的 `linkpulse-host`；
   - `linkpulse-host` 立即调用本机 `POST https://127.0.0.1:47990/api/pin`（无需重启 Apollo，也无需你在 Windows 上手动输入任何 4 位 PIN）；
   - Windows 控制台会打印 `Zero-PIN pairing succeeded via Apollo /api/pin (zero restart)`，Mac 随即弹出纯原生 Metal GPU 远程桌面窗口开始串流！
4. 配对完成后，Mac 的客户端证书已被 Apollo 持久信任，之后再次点击「进入桌面」会直接 mTLS 秒连起流。

---

## 5. 常见问题排查

| 现象 | 排查方法 |
| :--- | :--- |
| `--doctor` 提示 `47989` / `47990` 不可达 | 确认 Windows 系统托盘中 Apollo 正在运行；或使用 `--manage-apollo` 并确认 `C:\Program Files\Apollo\apollo.exe` 存在。 |
| 静默配对返回 `Apollo Web UI 认证失败 (HTTP 401)` | 核对 `--apollo-user` / `--apollo-pass` 是否与 `https://localhost:47990` 登录账号一致；重新带正确参数启动一次即可覆盖持久化配置。 |
| Mac 看到设备在线但无法起流 / 一直连接中 | 检查 Windows 防火墙是否把当前 Wi-Fi/以太网识别为「公用网络」并拦截了 `47984/47989` 与 UDP `47998-48010`，将网络配置切换为「专用网络」并放行 Apollo。 |
| 连接后黑屏或分辨率不匹配 MacBook | 确认 Apollo 已安装 SudoVDA 虚拟屏驱动并在 `Applications → Desktop` 启用 Virtual Display；若被控机锁屏，请确认 Apollo 以 Windows 系统服务模式运行。 |
| 想重置本地持久化配置 | 删除 `%APPDATA%\LinkPulse\host\` 下的 `host_config.json` 与 `linkpulse_state.json`，再按第 3 步重新启动即可。 |
