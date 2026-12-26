use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{
        connect_info::ConnectInfo,
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{Extensions, HeaderMap},
    response::Response,
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceInfo, DeviceStatus, SignalingMessage,
};
use serde::Deserialize;
use tokio::sync::{mpsc, RwLock};
use uuid::Uuid;

use crate::{error::ApiError, AppState};

const WS_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);
const WS_PING_INTERVAL: Duration = Duration::from_secs(20);

struct ClientConn {
    tx: mpsc::UnboundedSender<SignalingMessage>,
    device_id: Option<String>,
    last_heartbeat: DateTime<Utc>,
}

#[derive(Default)]
struct UserHub {
    connections: HashMap<Uuid, ClientConn>,
}

#[derive(Clone, Default)]
pub struct SignalHub {
    users: Arc<RwLock<HashMap<String, UserHub>>>,
}

impl SignalHub {
    pub async fn register_connection(
        &self,
        user_id: &str,
        conn_id: Uuid,
        tx: mpsc::UnboundedSender<SignalingMessage>,
    ) {
        let mut users = self.users.write().await;
        let hub = users.entry(user_id.to_string()).or_default();
        hub.connections.insert(
            conn_id,
            ClientConn {
                tx,
                device_id: None,
                last_heartbeat: Utc::now(),
            },
        );
    }

    pub async fn bind_device(&self, user_id: &str, conn_id: Uuid, device_id: String) {
        let mut users = self.users.write().await;
        if let Some(hub) = users.get_mut(user_id) {
            if let Some(conn) = hub.connections.get_mut(&conn_id) {
                conn.device_id = Some(device_id);
                conn.last_heartbeat = Utc::now();
            }
        }
    }

    pub async fn record_heartbeat(&self, user_id: &str, conn_id: Uuid, ts: DateTime<Utc>) {
        let mut users = self.users.write().await;
        if let Some(hub) = users.get_mut(user_id) {
            if let Some(conn) = hub.connections.get_mut(&conn_id) {
                conn.last_heartbeat = ts;
            }
        }
    }

    /// Removes a connection and returns `(device_id, went_completely_offline)`.
    pub async fn remove_connection(&self, user_id: &str, conn_id: Uuid) -> Option<(String, bool)> {
        let mut users = self.users.write().await;
        let hub = users.get_mut(user_id)?;
        let removed = hub.connections.remove(&conn_id)?;
        let device_id = removed.device_id?;

        let still_online = hub
            .connections
            .values()
            .any(|c| c.device_id.as_deref() == Some(device_id.as_str()));

        if hub.connections.is_empty() {
            users.remove(user_id);
        }

        Some((device_id, !still_online))
    }

    pub async fn online_device_ids(&self, user_id: &str) -> HashSet<String> {
        let users = self.users.read().await;
        let Some(hub) = users.get(user_id) else {
            return HashSet::new();
        };
        hub.connections
            .values()
            .filter_map(|c| c.device_id.clone())
            .collect()
    }

    pub async fn is_device_online(&self, user_id: &str, device_id: &str) -> bool {
        let users = self.users.read().await;
        users.get(user_id).is_some_and(|hub| {
            hub.connections
                .values()
                .any(|c| c.device_id.as_deref() == Some(device_id))
        })
    }

    pub async fn broadcast_to_user(
        &self,
        user_id: &str,
        msg: SignalingMessage,
        exclude_conn: Option<Uuid>,
    ) {
        let users = self.users.read().await;
        let Some(hub) = users.get(user_id) else {
            return;
        };
        for (cid, conn) in &hub.connections {
            if exclude_conn == Some(*cid) {
                continue;
            }
            let _ = conn.tx.send(msg.clone());
        }
    }

    pub async fn send_to_device(
        &self,
        user_id: &str,
        device_id: &str,
        msg: SignalingMessage,
    ) -> usize {
        let users = self.users.read().await;
        let Some(hub) = users.get(user_id) else {
            return 0;
        };
        let mut delivered = 0;
        for conn in hub.connections.values() {
            if conn.device_id.as_deref() == Some(device_id) && conn.tx.send(msg.clone()).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }

    pub async fn broadcast_wol_to_online_agents(
        &self,
        user_id: &str,
        target_device_id: &str,
        mac_address: Option<String>,
    ) -> usize {
        let users = self.users.read().await;
        let Some(hub) = users.get(user_id) else {
            return 0;
        };
        let msg = SignalingMessage::WakeOnLanRequested {
            target_device_id: target_device_id.to_string(),
            mac_address,
        };
        let mut notified = 0;
        for conn in hub.connections.values() {
            if conn.device_id.as_deref() == Some(target_device_id) {
                continue;
            }
            if conn.tx.send(msg.clone()).is_ok() {
                notified += 1;
            }
        }
        notified
    }
}

#[derive(Deserialize)]
pub struct WsAuthQuery {
    token: Option<String>,
}

pub async fn ws_signal_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    extensions: Extensions,
) -> Result<Response, ApiError> {
    let header_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let token = header_token
        .or(query.token.as_deref())
        .ok_or_else(|| ApiError::Unauthorized("WebSocket 缺少鉴权令牌".to_string()))?;

    let user = state.auth.verify_token(token)?;
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());

    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user.user_id, peer_ip)))
}

async fn handle_socket(
    socket: WebSocket,
    state: AppState,
    user_id: String,
    peer_ip: Option<IpAddr>,
) {
    let conn_id = Uuid::new_v4();
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<SignalingMessage>();

    state
        .hub
        .register_connection(&user_id, conn_id, tx.clone())
        .await;

    tracing::info!(%user_id, %conn_id, "WebSocket signaling client connected");

    // Send initial device snapshot with live online statuses.
    if let Ok(mut devices) = state.db.list_devices_for_user(&user_id) {
        let online_ids = state.hub.online_device_ids(&user_id).await;
        apply_online_status(&mut devices, &online_ids);
        let _ = tx.send(SignalingMessage::Snapshot { devices });
    }

    let writer_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
        ping_interval.tick().await;
        loop {
            tokio::select! {
                Some(msg) = rx.recv() => {
                    match serde_json::to_string(&msg) {
                        Ok(text) => {
                            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Failed to serialize signaling message");
                        }
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    loop {
        let incoming = tokio::time::timeout(WS_HEARTBEAT_TIMEOUT, ws_rx.next()).await;
        match incoming {
            Ok(Some(Ok(Message::Text(text)))) => {
                match serde_json::from_str::<SignalingMessage>(&text) {
                    Ok(msg) => {
                        handle_client_message(&state, &user_id, conn_id, peer_ip, &tx, msg).await;
                    }
                    Err(err) => {
                        let _ = tx.send(SignalingMessage::Error {
                            message: format!("无法解析信令消息: {err}"),
                        });
                    }
                }
            }
            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {
                state
                    .hub
                    .record_heartbeat(&user_id, conn_id, Utc::now())
                    .await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
            Ok(Some(Ok(Message::Binary(_)))) => {}
            Ok(Some(Err(err))) => {
                tracing::debug!(%user_id, %conn_id, error = %err, "WebSocket receive error");
                break;
            }
            Err(_) => {
                tracing::info!(%user_id, %conn_id, "WebSocket heartbeat timeout; closing connection");
                break;
            }
        }
    }

    writer_task.abort();

    if let Some((device_id, went_offline)) = state.hub.remove_connection(&user_id, conn_id).await {
        if went_offline {
            let now = Utc::now();
            let _ = state.db.touch_device_last_seen(&user_id, &device_id, now);
            state
                .hub
                .broadcast_to_user(
                    &user_id,
                    SignalingMessage::DeviceOffline {
                        device_id: device_id.clone(),
                        last_seen: now,
                    },
                    None,
                )
                .await;

            if let Ok(Some(mut device)) = state.db.get_device_for_user(&user_id, &device_id) {
                device.status = DeviceStatus::Offline;
                device.latency_ms = None;
                device.connection_label = "离线".to_string();
                device.last_seen = Some(now);
                state
                    .hub
                    .broadcast_to_user(
                        &user_id,
                        SignalingMessage::DeviceStateUpdated { device },
                        None,
                    )
                    .await;
            }
            tracing::info!(%user_id, %device_id, "Device transitioned offline");
        }
    }

    tracing::info!(%user_id, %conn_id, "WebSocket signaling client disconnected");
}

async fn handle_client_message(
    state: &AppState,
    user_id: &str,
    conn_id: Uuid,
    peer_ip: Option<IpAddr>,
    tx: &mpsc::UnboundedSender<SignalingMessage>,
    msg: SignalingMessage,
) {
    match msg {
        SignalingMessage::RegisterDevice { mut device } => {
            if device.device_id.trim().is_empty() || device.name.trim().is_empty() {
                let _ = tx.send(SignalingMessage::Error {
                    message: "device_id 与 name 不能为空".to_string(),
                });
                return;
            }

            let port = device.apollo_http_port.unwrap_or(47989);
            sanitize_and_enrich_candidates(&mut device.candidates, peer_ip, port);

            let now = Utc::now();
            match state.db.upsert_device(user_id, &device, now) {
                Ok(mut saved) => {
                    state
                        .hub
                        .bind_device(user_id, conn_id, saved.device_id.clone())
                        .await;
                    mark_online(&mut saved);
                    state
                        .hub
                        .broadcast_to_user(
                            user_id,
                            SignalingMessage::DeviceStateUpdated { device: saved },
                            None,
                        )
                        .await;

                    // Refresh snapshot for the newly registered client so it has full view.
                    if let Ok(mut devices) = state.db.list_devices_for_user(user_id) {
                        let online_ids = state.hub.online_device_ids(user_id).await;
                        apply_online_status(&mut devices, &online_ids);
                        let _ = tx.send(SignalingMessage::Snapshot { devices });
                    }
                }
                Err(err) => {
                    let _ = tx.send(SignalingMessage::Error {
                        message: format!("设备注册失败: {err}"),
                    });
                }
            }
        }
        SignalingMessage::UpdateHostState {
            device_id,
            allow_remote,
            mut candidates,
            mac_address,
            probe_port,
        } => {
            sanitize_and_enrich_candidates(&mut candidates, peer_ip, 47989);
            let now = Utc::now();
            match state.db.update_device_host_state(
                user_id,
                &device_id,
                allow_remote,
                &candidates,
                mac_address.as_deref(),
                probe_port,
                now,
            ) {
                Ok(Some(mut updated)) => {
                    if state.hub.is_device_online(user_id, &device_id).await {
                        mark_online(&mut updated);
                    }
                    state
                        .hub
                        .broadcast_to_user(
                            user_id,
                            SignalingMessage::DeviceStateUpdated { device: updated },
                            None,
                        )
                        .await;
                }
                Ok(None) => {
                    let _ = tx.send(SignalingMessage::Error {
                        message: "设备尚未注册，无法更新主机状态".to_string(),
                    });
                }
                Err(err) => {
                    let _ = tx.send(SignalingMessage::Error {
                        message: format!("更新主机状态失败: {err}"),
                    });
                }
            }
        }
        SignalingMessage::Heartbeat {
            device_id,
            timestamp,
        } => {
            state.hub.record_heartbeat(user_id, conn_id, timestamp).await;
            let _ = state.db.touch_device_last_seen(user_id, &device_id, Utc::now());
        }
        SignalingMessage::SilentPairPinRequested {
            session_id,
            target_device_id,
            pin,
            client_name,
            client_unique_id,
        } => {
            let delivered = state
                .hub
                .send_to_device(
                    user_id,
                    &target_device_id,
                    SignalingMessage::SilentPairPinRequested {
                        session_id,
                        target_device_id: target_device_id.clone(),
                        pin,
                        client_name: client_name.clone(),
                        client_unique_id,
                    },
                )
                .await;
            tracing::info!(
                %session_id,
                %target_device_id,
                %client_name,
                delivered,
                "Routed SilentPairPinRequested"
            );
            if delivered == 0 {
                let _ = tx.send(SignalingMessage::SilentPairResult {
                    session_id,
                    target_device_id,
                    success: false,
                    method: "relay_pin".to_string(),
                    error: Some("目标被控端未在线，无法自动完成静默配对".to_string()),
                });
            }
        }
        SignalingMessage::SilentPairResult {
            session_id,
            target_device_id,
            success,
            method,
            error,
        } => {
            tracing::info!(
                %session_id,
                %target_device_id,
                success,
                %method,
                ?error,
                "Broadcasting SilentPairResult"
            );
            state
                .hub
                .broadcast_to_user(
                    user_id,
                    SignalingMessage::SilentPairResult {
                        session_id,
                        target_device_id,
                        success,
                        method,
                        error,
                    },
                    Some(conn_id),
                )
                .await;
        }
        _ => {}
    }
}

pub fn apply_online_status(devices: &mut [DeviceInfo], online_ids: &HashSet<String>) {
    for device in devices {
        if online_ids.contains(&device.device_id) {
            mark_online(device);
        } else {
            device.status = DeviceStatus::Offline;
            device.latency_ms = None;
            device.connection_label = "离线".to_string();
        }
    }
}

pub fn mark_online(device: &mut DeviceInfo) {
    device.status = DeviceStatus::Online;
    if device.connection_label.is_empty() || device.connection_label == "离线" {
        device.connection_label = "在线 · 已连接控制面".to_string();
    }
}

fn is_proxy_tun_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    (a == 198 && (b == 18 || b == 19)) || (a == 100 && (64..=127).contains(&b))
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn sanitize_and_enrich_candidates(
    candidates: &mut Vec<ConnectionCandidate>,
    peer_ip: Option<IpAddr>,
    default_port: u16,
) {
    // Strip fake-IP proxy TUN candidates (e.g. Clash/Mihomo/Surge 198.18.0.1).
    candidates.retain(|c| match c.addr.parse::<SocketAddr>() {
        Ok(sock) => match sock.ip() {
            IpAddr::V4(v4) => !is_proxy_tun_ipv4(v4),
            IpAddr::V6(_) => true,
        },
        Err(_) => true,
    });

    // If the TCP peer connecting to Control Server is a real LAN IPv4 (e.g. 192.168.5.8),
    // promote it as the top-priority LAN candidate so proxies/TUNs on either host never break LAN direct dialing.
    if let Some(IpAddr::V4(v4)) = peer_ip {
        if !v4.is_loopback() && is_rfc1918_ipv4(v4) && !is_proxy_tun_ipv4(v4) {
            let port = candidates
                .iter()
                .find_map(|c| c.addr.parse::<SocketAddr>().ok().map(|s| s.port()))
                .unwrap_or(default_port);
            let observed_addr = format!("{v4}:{port}");
            if let Some(existing) = candidates.iter_mut().find(|c| c.addr == observed_addr) {
                existing.priority = existing.priority.max(105);
            } else {
                candidates.insert(
                    0,
                    ConnectionCandidate {
                        candidate_type: CandidateType::LanIpv4,
                        addr: observed_addr,
                        priority: 105,
                    },
                );
            }
        }
    }
}
