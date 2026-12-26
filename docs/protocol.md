# LinkPulse 通信与会话协议契约（v1 / v2）

本文档定义 Control Server、共享核心 `linkpulse-core`、被控守护进程与各端主控之间的数据契约，与 `crates/linkpulse-proto` 保持严格一致。

## 1. 无感一键建连流程（消灭手动 PIN 码）

1. **设备注册**：被控端（Win Apollo 托管服务 / macOS 被控守护）使用同账号 JWT 登录 Control Server，建立 WebSocket 心跳连接，上报 `device_id`、OS、硬件编解码能力、局域网候选地址 `candidates` 以及设备客户端/服务端证书指纹。
2. **设备发现与状态推送**：主控端登录同账号后拉取设备列表，并通过 WebSocket 接收在线/离线增量事件；同时通过局域网 mDNS（`_linkpulse._udp.local.`）进行局域网零延迟探测与 RTT 测算。
3. **静默会话协商**：主控端点击「进入桌面」后，向 Control Server 发起 `SessionRequest`（携带目标 `device_id`、期望画质预设、主控端分辨率与刷新率、主控端客户端证书）。
4. **证书静默注入**：Control Server 校验主控端与被控端归属同一账号后，下发一次性 `SessionGrant`（含签名短期 Token、有效候选地址列表），并通知被控端托管服务将主控端证书静默写入 Apollo/被控端信任列表，跳过手动 4 位 PIN 确认。
5. **直连起流**：主控端依据 `candidates` 优先级顺序尝试连接（v1 优先 `lan_ipv4` / `lan_ipv6`，v2 无缝追加 `p2p_virtual` 与 `relay`），调用 `moonlight-common-c` 发起 RTSP/ENet/UDP 串流；被控端按主控分辨率自动就绪 SudoVDA 虚拟屏并开始硬编推流。

## 2. 设备能力与传输候选数据结构

```json
{
  "device_id": "win-workstation-01",
  "name": "主力工作站",
  "os": "windows",
  "os_version": "Windows 11",
  "status": "online",
  "capabilities": {
    "max_resolution": "3840x2160",
    "max_fps": 120,
    "codecs": ["hevc", "av1", "h264"],
    "chroma_444": true,
    "virtual_display": true
  },
  "candidates": [
    { "type": "lan_ipv4", "addr": "192.168.1.88:47989", "priority": 100 },
    { "type": "lan_ipv6", "addr": "[fe80::1]:47989", "priority": 90 },
    { "type": "p2p_virtual", "addr": "10.144.0.2:47989", "priority": 50 }
  ]
}
```

## 3. 画质预设映射（客户端 ↔ 串流内核）

| 预设标识 | 中文名 | 目标分辨率 | 目标帧率 | 码率参考 | 色度抽样 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `smooth` | 流畅 | 1920×1080 | 60 fps | 15 Mbps | 4:2:0 |
| `balanced` | 均衡 | 2560×1440 | 60 / 120 fps | 35 Mbps | 4:2:0 |
| `original` | 原画 | 3840×2160（匹配主控/原生） | 120 / 144 fps | 80~120 Mbps | 4:4:4（支持时） |

## 4. Control Server REST & WebSocket 路由规划（Phase 1）

- `GET /health` — 服务健康检查
- `POST /api/v1/auth/login` — 账号密码登录，签发 JWT
- `POST /api/v1/auth/qr` — 创建扫码登录会话（桌面端轮询 / 移动端确认）
- `GET /api/v1/devices` — 获取当前账号名下设备列表与能力信息
- `POST /api/v1/sessions` — 请求创建一次性无感远程会话（返回 `SessionGrant`）
- `POST /api/v1/devices/:id/wake` — 触发同局域网在线代理节点广播 WOL 魔术包
- `GET /ws/v1/signal` — 双向信令通道（心跳、设备上下线推送、静默证书注入指令）
