use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::ControlFlow,
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{
        connect_info::ConnectInfo,
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{
        header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL},
        Extensions, HeaderMap,
    },
    response::Response,
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceInfo, DeviceStatus, RelayTicket, SessionPermission,
    SignalingMessage, DEFAULT_LINKPULSE_HTTP_PORT,
};
use serde::Deserialize;
use tokio::sync::{mpsc, watch, RwLock};
use uuid::Uuid;

use crate::{
    db::{ClaimSilentPairPinError, RevocationReplayCursor},
    error::ApiError,
    AppState,
};

/// Bounded outbound signaling queue capacity per WebSocket connection.
pub const WS_OUTBOUND_CHANNEL_CAPACITY: usize = 256;

const WS_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);
const WS_PING_INTERVAL: Duration = Duration::from_secs(20);
const WS_FIRST_FRAME_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const WS_RECONNECT_REVOCATION_LOOKBACK_HOURS: i64 = 24;
const WS_RECONNECT_REVOCATION_PAGE_SIZE: usize = 128;
const WS_RELIABLE_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CRITICAL_LIVE_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(2);

struct ClientConn {
    tx: mpsc::Sender<SignalingMessage>,
    force_close_tx: watch::Sender<bool>,
    device_id: Option<String>,
    last_heartbeat: DateTime<Utc>,
}

async fn wait_force_close(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}

#[derive(Default)]
struct UserHub {
    connections: HashMap<Uuid, ClientConn>,
}

#[derive(Clone, Default)]
pub struct SignalHub {
    users: Arc<RwLock<HashMap<String, UserHub>>>,
}

fn try_enqueue_signal(
    tx: &mpsc::Sender<SignalingMessage>,
    conn_id: Option<Uuid>,
    msg: SignalingMessage,
) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::warn!(
                ?conn_id,
                "Dropping outbound WS signaling message: bounded client queue is full"
            );
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Reliable backpressure-respecting outbound enqueue for security-critical reconnect
/// reconciliation messages (`AssistSessionActivated`, `SessionGrantRevoked`, `Snapshot`).
///
/// Awaits outbound channel capacity up to `timeout` as the independent WS writer task drains
/// frames to the socket. Returns `Err(())` if the peer socket closed or stalled past `timeout`
/// without draining, signaling the WS read loop to tear down the connection rather than leave a
/// host registered with dropped revocations (N18).
async fn enqueue_signal_reliable(
    tx: &mpsc::Sender<SignalingMessage>,
    conn_id: Option<Uuid>,
    msg: SignalingMessage,
    timeout: Duration,
) -> Result<(), ()> {
    match tokio::time::timeout(timeout, tx.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => {
            tracing::warn!(
                ?conn_id,
                "Reliable outbound WS signaling enqueue failed: client channel closed"
            );
            Err(())
        }
        Err(_) => {
            tracing::warn!(
                ?conn_id,
                timeout_secs = timeout.as_secs(),
                "Reliable outbound WS signaling enqueue timed out under backpressure"
            );
            Err(())
        }
    }
}

impl SignalHub {
    pub async fn register_connection(
        &self,
        user_id: &str,
        conn_id: Uuid,
        tx: mpsc::Sender<SignalingMessage>,
    ) {
        let _ = self
            .register_connection_with_close_notify(user_id, conn_id, tx)
            .await;
    }

    pub async fn register_connection_with_close_notify(
        &self,
        user_id: &str,
        conn_id: Uuid,
        tx: mpsc::Sender<SignalingMessage>,
    ) -> watch::Receiver<bool> {
        let (force_close_tx, force_close_rx) = watch::channel(false);
        let mut users = self.users.write().await;
        let hub = users.entry(user_id.to_string()).or_default();
        hub.connections.insert(
            conn_id,
            ClientConn {
                tx,
                force_close_tx,
                device_id: None,
                last_heartbeat: Utc::now(),
            },
        );
        force_close_rx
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

    pub async fn bound_device_id(&self, user_id: &str, conn_id: Uuid) -> Option<String> {
        let users = self.users.read().await;
        users
            .get(user_id)
            .and_then(|hub| hub.connections.get(&conn_id))
            .and_then(|conn| conn.device_id.clone())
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
            let _ = try_enqueue_signal(&conn.tx, Some(*cid), msg.clone());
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
        for (cid, conn) in &hub.connections {
            if conn.device_id.as_deref() == Some(device_id)
                && try_enqueue_signal(&conn.tx, Some(*cid), msg.clone())
            {
                delivered += 1;
            }
        }
        delivered
    }

    /// Fail-closed critical delivery for live `SessionGrantRevoked` notifications (N18).
    ///
    /// Never silently drops a revocation when a device's outbound queue is saturated:
    /// awaits channel capacity up to `timeout` outside the hub lock, and if a stalled or
    /// unresponsive connection still cannot accept the revocation, evicts it from `SignalHub`
    /// and signals `force_close` so the host disconnects immediately and MUST reconnect and
    /// reconcile cleanly from scratch.
    pub async fn send_critical_to_device_with_timeout(
        &self,
        user_id: &str,
        device_id: &str,
        msg: SignalingMessage,
        timeout: Duration,
    ) -> usize {
        let targets: Vec<(Uuid, mpsc::Sender<SignalingMessage>, watch::Sender<bool>)> = {
            let users = self.users.read().await;
            let Some(hub) = users.get(user_id) else {
                return 0;
            };
            hub.connections
                .iter()
                .filter(|(_, conn)| conn.device_id.as_deref() == Some(device_id))
                .map(|(cid, conn)| (*cid, conn.tx.clone(), conn.force_close_tx.clone()))
                .collect()
        };

        let mut delivered = 0usize;
        let mut stalled_or_closed: Vec<(Uuid, watch::Sender<bool>)> = Vec::new();
        for (cid, tx, force_close_tx) in targets {
            match tx.try_send(msg.clone()) {
                Ok(()) => delivered += 1,
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    match tokio::time::timeout(timeout, tx.send(unsent)).await {
                        Ok(Ok(())) => delivered += 1,
                        Ok(Err(_)) | Err(_) => {
                            tracing::warn!(
                                %user_id,
                                %device_id,
                                conn_id = %cid,
                                "Critical signaling frame could not be enqueued; forcibly disconnecting stalled host socket for mandatory reconnect reconciliation (N18)"
                            );
                            stalled_or_closed.push((cid, force_close_tx));
                        }
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    stalled_or_closed.push((cid, force_close_tx));
                }
            }
        }

        if !stalled_or_closed.is_empty() {
            let mut users = self.users.write().await;
            if let Some(hub) = users.get_mut(user_id) {
                for (cid, _) in &stalled_or_closed {
                    hub.connections.remove(cid);
                }
                if hub.connections.is_empty() {
                    users.remove(user_id);
                }
            }
            drop(users);
            for (_, force_close_tx) in stalled_or_closed {
                // Persistent level-triggered cancellation: never lost even if `handle_socket`
                // is currently awaiting `handle_client_message` outside its read select (N18).
                let _ = force_close_tx.send(true);
            }
        }

        delivered
    }

    pub async fn notify_session_grant_revoked(
        &self,
        user_id: &str,
        target_device_id: &str,
        session_id: Uuid,
        assist_id: Option<Uuid>,
        reason: Option<String>,
    ) -> usize {
        self.send_critical_to_device_with_timeout(
            user_id,
            target_device_id,
            SignalingMessage::SessionGrantRevoked {
                session_id,
                target_device_id: target_device_id.to_string(),
                assist_id,
                reason,
            },
            WS_CRITICAL_LIVE_ENQUEUE_TIMEOUT,
        )
        .await
    }

    pub async fn notify_relay_tunnel_requested(
        &self,
        owner_user_id: &str,
        ticket: RelayTicket,
    ) -> usize {
        let target_device_id = ticket.target_device_id.clone();
        self.send_to_device(
            owner_user_id,
            &target_device_id,
            SignalingMessage::RelayTunnelRequested { ticket },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn notify_assist_session_activated(
        &self,
        owner_user_id: &str,
        assist_id: Uuid,
        session_id: Uuid,
        target_device_id: &str,
        controller_device_id: &str,
        controller_spki_sha256: &str,
        allowed_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
    ) -> usize {
        self.send_critical_to_device_with_timeout(
            owner_user_id,
            target_device_id,
            SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id: target_device_id.to_string(),
                controller_device_id: controller_device_id.to_string(),
                controller_spki_sha256: controller_spki_sha256.to_string(),
                allowed_permissions,
                expires_at,
            },
            WS_CRITICAL_LIVE_ENQUEUE_TIMEOUT,
        )
        .await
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
        for (cid, conn) in &hub.connections {
            if conn.device_id.as_deref() == Some(target_device_id) {
                continue;
            }
            if try_enqueue_signal(&conn.tx, Some(*cid), msg.clone()) {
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

#[derive(Deserialize)]
struct FirstFrameAuth {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    token: String,
}

fn extract_subprotocol_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let mut extracted_token = None;
    let mut has_v1_proto = false;
    let mut matched_token_proto = None;

    for hdr in headers.get_all(SEC_WEBSOCKET_PROTOCOL) {
        if let Ok(raw) = hdr.to_str() {
            for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if item == "linkpulse-v1" {
                    has_v1_proto = true;
                } else if let Some(tok) = item
                    .strip_prefix("linkpulse-auth.")
                    .or_else(|| item.strip_prefix("bearer."))
                {
                    let trimmed = tok.trim();
                    if !trimmed.is_empty() && extracted_token.is_none() {
                        extracted_token = Some(trimmed.to_string());
                        matched_token_proto = Some(item.to_string());
                    }
                }
            }
        }
    }

    let selected_proto = if has_v1_proto {
        Some("linkpulse-v1".to_string())
    } else {
        matched_token_proto
    };
    (extracted_token, selected_proto)
}

fn has_reverse_proxy_headers(headers: &HeaderMap) -> bool {
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "via",
        "cf-connecting-ip",
    ];
    PROXY_HEADERS.iter().any(|name| headers.contains_key(*name))
}

pub async fn ws_signal_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    extensions: Extensions,
) -> Result<Response, ApiError> {
    let header_token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let (subprotocol_token, selected_proto) = extract_subprotocol_auth(&headers);
    let query_token = query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    // Support Authorization header, Sec-WebSocket-Protocol subprotocol, legacy ?token= query,
    // or first-frame JSON auth when none is supplied at upgrade time.
    let pre_authenticated_user_id = if let Some(token) = header_token
        .or(subprotocol_token)
        .or(query_token)
    {
        let user = state.auth.verify_token(&token)?;
        Some(user.user_id)
    } else {
        None
    };

    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let behind_reverse_proxy = has_reverse_proxy_headers(&headers);

    let ws = match selected_proto {
        Some(proto) => ws.protocols([proto]),
        None => ws,
    };

    Ok(ws.on_upgrade(move |socket| {
        handle_socket(
            socket,
            state,
            pre_authenticated_user_id,
            peer_ip,
            behind_reverse_proxy,
        )
    }))
}

async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    pre_authenticated_user_id: Option<String>,
    peer_ip: Option<IpAddr>,
    behind_reverse_proxy: bool,
) {
    let user_id = match pre_authenticated_user_id {
        Some(uid) => uid,
        None => match authenticate_first_frame(&mut socket, &state).await {
            Ok(uid) => uid,
            Err(msg) => {
                if let Ok(text) = serde_json::to_string(&SignalingMessage::Error { message: msg }) {
                    let _ = socket.send(Message::Text(text.into())).await;
                }
                let _ = socket.send(Message::Close(None)).await;
                return;
            }
        },
    };

    let conn_id = Uuid::new_v4();
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<SignalingMessage>(WS_OUTBOUND_CHANNEL_CAPACITY);

    let mut force_close_rx = state
        .hub
        .register_connection_with_close_notify(&user_id, conn_id, tx.clone())
        .await;

    tracing::info!(%user_id, %conn_id, "WebSocket signaling client connected");

    // Send initial device snapshot with live online statuses.
    if let Ok(mut devices) = state.db.list_devices_for_user(&user_id) {
        let online_ids = state.hub.online_device_ids(&user_id).await;
        apply_online_status(&mut devices, &online_ids);
        let _ = try_enqueue_signal(&tx, Some(conn_id), SignalingMessage::Snapshot { devices });
    }

    let mut writer_force_close_rx = force_close_rx.clone();
    let writer_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
        ping_interval.tick().await;
        loop {
            if *writer_force_close_rx.borrow() {
                let _ = ws_tx.send(Message::Close(None)).await;
                break;
            }
            tokio::select! {
                biased;
                _ = wait_force_close(&mut writer_force_close_rx) => {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    break;
                }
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
        if *force_close_rx.borrow() {
            tracing::warn!(%user_id, %conn_id, "Closing WebSocket connection due to persistent SignalHub fail-closed eviction (N18)");
            break;
        }
        let incoming = tokio::select! {
            biased;
            _ = wait_force_close(&mut force_close_rx) => {
                tracing::warn!(%user_id, %conn_id, "Closing WebSocket connection due to SignalHub fail-closed eviction (N18)");
                break;
            }
            res = tokio::time::timeout(WS_HEARTBEAT_TIMEOUT, ws_rx.next()) => res,
        };
        match incoming {
            Ok(Some(Ok(Message::Text(text)))) => {
                match serde_json::from_str::<SignalingMessage>(&text) {
                    Ok(msg) => {
                        let handled = tokio::select! {
                            biased;
                            _ = wait_force_close(&mut force_close_rx) => {
                                tracing::warn!(
                                    %user_id,
                                    %conn_id,
                                    "Closing WebSocket connection evicted during active message handling (N18)"
                                );
                                ControlFlow::Break(())
                            }
                            flow = handle_client_message(
                                &state,
                                &user_id,
                                conn_id,
                                peer_ip,
                                behind_reverse_proxy,
                                &tx,
                                msg,
                            ) => flow,
                        };
                        if handled.is_break() {
                            tracing::warn!(
                                %user_id,
                                %conn_id,
                                "Closing WebSocket connection after signaling handler aborted reconciliation"
                            );
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = try_enqueue_signal(
                            &tx,
                            Some(conn_id),
                            SignalingMessage::Error {
                                message: format!("无法解析信令消息: {err}"),
                            },
                        );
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
    let _ = writer_task.await;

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

async fn authenticate_first_frame(
    socket: &mut WebSocket,
    state: &AppState,
) -> Result<String, String> {
    let frame = tokio::time::timeout(WS_FIRST_FRAME_AUTH_TIMEOUT, socket.next())
        .await
        .map_err(|_| "WebSocket 首帧鉴权超时".to_string())?;
    let Some(Ok(Message::Text(text))) = frame else {
        return Err("WebSocket 缺少鉴权令牌".to_string());
    };
    let parsed: FirstFrameAuth =
        serde_json::from_str(&text).map_err(|_| "WebSocket 首帧鉴权格式无效".to_string())?;
    if let Some(ref kind) = parsed.kind {
        if kind != "auth" {
            return Err("WebSocket 首帧必须为 auth 鉴权消息".to_string());
        }
    }
    let token = parsed.token.trim();
    if token.is_empty() {
        return Err("WebSocket 缺少鉴权令牌".to_string());
    }
    state
        .auth
        .verify_token(token)
        .map(|user| user.user_id)
        .map_err(|_| "WebSocket 鉴权令牌无效或已过期".to_string())
}

async fn handle_client_message(
    state: &AppState,
    user_id: &str,
    conn_id: Uuid,
    peer_ip: Option<IpAddr>,
    behind_reverse_proxy: bool,
    tx: &mpsc::Sender<SignalingMessage>,
    msg: SignalingMessage,
) -> ControlFlow<()> {
    match msg {
        SignalingMessage::RegisterDevice { mut device } => {
            if device.device_id.trim().is_empty() || device.name.trim().is_empty() {
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::Error {
                        message: "device_id 与 name 不能为空".to_string(),
                    },
                );
                return ControlFlow::Continue(());
            }

            if let Some(existing_device_id) = state.hub.bound_device_id(user_id, conn_id).await {
                if existing_device_id != device.device_id {
                    let _ = try_enqueue_signal(
                        tx,
                        Some(conn_id),
                        SignalingMessage::Error {
                            message: "当前连接已绑定其他设备，禁止切换 device_id".to_string(),
                        },
                    );
                    return ControlFlow::Continue(());
                }
            }

            let port = device
                .apollo_http_port
                .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
            sanitize_and_enrich_candidates(
                &mut device.candidates,
                peer_ip,
                behind_reverse_proxy,
                port,
            );

            let online_ids = state.hub.online_device_ids(user_id).await;
            let now = Utc::now();
            match state.db.upsert_device(user_id, &device, &online_ids, now) {
                Ok(mut saved) => {
                    let registered_device_id = saved.device_id.clone();

                    // Broadcast updated online state and deliver refreshed Snapshot first
                    // (preserving wire ordering expected by RegisterDevice clients), while
                    // deferring `bind_device` until after Phase 1 reconciliation + running
                    // Phase 3 post-bind catch-up so concurrent revocations NEVER escape (N18).
                    mark_online(&mut saved);
                    state
                        .hub
                        .broadcast_to_user(
                            user_id,
                            SignalingMessage::DeviceStateUpdated { device: saved },
                            None,
                        )
                        .await;

                    if let Ok(mut devices) = state.db.list_devices_for_user(user_id) {
                        let mut snap_online_ids = state.hub.online_device_ids(user_id).await;
                        snap_online_ids.insert(registered_device_id.clone());
                        apply_online_status(&mut devices, &snap_online_ids);
                        if enqueue_signal_reliable(
                            tx,
                            Some(conn_id),
                            SignalingMessage::Snapshot { devices },
                            WS_RELIABLE_ENQUEUE_TIMEOUT,
                        )
                        .await
                        .is_err()
                        {
                            return ControlFlow::Break(());
                        }
                    }

                    // N18 zero-gap 2-phase reconnect reconciliation:
                    // Phase 1 runs BEFORE `bind_device` (so live revocations cannot race with
                    // a saturated replay channel prior to binding), replays ALL active hosted
                    // assist activations AND ALL paginated recent revocations reliably, then
                    // Phase 2 binds the device in `SignalHub` (enabling fail-closed live
                    // `send_critical_to_device_with_timeout`), and Phase 3 executes a post-bind
                    // catch-up pagination pass deduplicated against Phase 1 so ANY revocation
                    // committed between Phase 1's DB snapshot and Phase 2's bind is guaranteed
                    // to be delivered (zero concurrent-interleaving gap!).
                    let reconcile_now = Utc::now();
                    let mut replayed_activated: HashSet<Uuid> = HashSet::new();
                    match state.db.list_active_hosted_assist_activations(
                        user_id,
                        &registered_device_id,
                        reconcile_now,
                    ) {
                        Ok(activations) => {
                            let replay_count = activations.len();
                            for activation in activations {
                                replayed_activated.insert(activation.session_id);
                                if enqueue_signal_reliable(
                                    tx,
                                    Some(conn_id),
                                    SignalingMessage::AssistSessionActivated {
                                        assist_id: activation.assist_id,
                                        session_id: activation.session_id,
                                        target_device_id: activation.target_device_id,
                                        controller_device_id: activation.controller_device_id,
                                        controller_spki_sha256: activation.controller_spki_sha256,
                                        allowed_permissions: activation.allowed_permissions,
                                        expires_at: activation.expires_at,
                                    },
                                    WS_RELIABLE_ENQUEUE_TIMEOUT,
                                )
                                .await
                                .is_err()
                                {
                                    tracing::warn!(
                                        %user_id,
                                        %conn_id,
                                        device_id = %registered_device_id,
                                        "Aborting RegisterDevice: failed to reliably enqueue AssistSessionActivated"
                                    );
                                    return ControlFlow::Break(());
                                }
                            }
                            if replay_count > 0 {
                                tracing::info!(
                                    %user_id,
                                    device_id = %registered_device_id,
                                    replay_count,
                                    "Replayed active hosted AssistSessionActivated sessions on RegisterDevice"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                %user_id,
                                %conn_id,
                                device_id = %registered_device_id,
                                error = %err,
                                "Failed to list active hosted assist activations during RegisterDevice; closing connection"
                            );
                            return ControlFlow::Break(());
                        }
                    }

                    let lookback = chrono::Duration::hours(WS_RECONNECT_REVOCATION_LOOKBACK_HOURS);
                    let mut replayed_revoked: HashSet<Uuid> = HashSet::new();
                    let mut revoked_replay_count = 0usize;
                    let mut revoked_pages = 0usize;
                    let mut cursor: Option<RevocationReplayCursor> = None;
                    loop {
                        let (revoked_sessions, next_cursor) = match state
                            .db
                            .list_recently_revoked_hosted_assist_sessions_page_for_owner(
                                user_id,
                                &registered_device_id,
                                reconcile_now,
                                lookback,
                                WS_RECONNECT_REVOCATION_PAGE_SIZE,
                                cursor.as_ref(),
                            ) {
                            Ok(page) => page,
                            Err(err) => {
                                tracing::warn!(
                                    %user_id,
                                    %conn_id,
                                    device_id = %registered_device_id,
                                    error = %err,
                                    "Failed to list recently revoked hosted assist sessions during RegisterDevice; closing connection"
                                );
                                return ControlFlow::Break(());
                            }
                        };
                        revoked_pages += 1;
                        for revoked in revoked_sessions {
                            replayed_revoked.insert(revoked.session_id);
                            if enqueue_signal_reliable(
                                tx,
                                Some(conn_id),
                                SignalingMessage::SessionGrantRevoked {
                                    session_id: revoked.session_id,
                                    target_device_id: revoked.target_device_id,
                                    assist_id: revoked.assist_id,
                                    reason: Some("协助授权在主机离线期间已被撤销".to_string()),
                                },
                                WS_RELIABLE_ENQUEUE_TIMEOUT,
                            )
                            .await
                            .is_err()
                            {
                                tracing::warn!(
                                    %user_id,
                                    %conn_id,
                                    device_id = %registered_device_id,
                                    replayed_so_far = revoked_replay_count,
                                    "Aborting RegisterDevice: failed to reliably enqueue SessionGrantRevoked"
                                );
                                return ControlFlow::Break(());
                            }
                            revoked_replay_count += 1;
                        }
                        match next_cursor {
                            Some(next) => cursor = Some(next),
                            None => break,
                        }
                    }

                    // Phase 2: Bind device into `SignalHub` so live critical revocations now also
                    // target this socket via fail-closed `send_critical_to_device_with_timeout`.
                    state
                        .hub
                        .bind_device(user_id, conn_id, registered_device_id.clone())
                        .await;

                    // Phase 3: Post-bind catch-up pass for BOTH newly activated hosted assist
                    // sessions (N20) AND newly revoked sessions (N18) committed in the window
                    // between Phase 1's DB snapshot and Phase 2's `bind_device`!
                    let catchup_now = Utc::now();
                    match state.db.list_active_hosted_assist_activations(
                        user_id,
                        &registered_device_id,
                        catchup_now,
                    ) {
                        Ok(activations) => {
                            for activation in activations {
                                if !replayed_activated.insert(activation.session_id) {
                                    continue;
                                }
                                if enqueue_signal_reliable(
                                    tx,
                                    Some(conn_id),
                                    SignalingMessage::AssistSessionActivated {
                                        assist_id: activation.assist_id,
                                        session_id: activation.session_id,
                                        target_device_id: activation.target_device_id,
                                        controller_device_id: activation.controller_device_id,
                                        controller_spki_sha256: activation.controller_spki_sha256,
                                        allowed_permissions: activation.allowed_permissions,
                                        expires_at: activation.expires_at,
                                    },
                                    WS_RELIABLE_ENQUEUE_TIMEOUT,
                                )
                                .await
                                .is_err()
                                {
                                    tracing::warn!(
                                        %user_id,
                                        %conn_id,
                                        device_id = %registered_device_id,
                                        "Aborting RegisterDevice: failed to reliably enqueue post-bind catch-up AssistSessionActivated (N20)"
                                    );
                                    return ControlFlow::Break(());
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                %user_id,
                                %conn_id,
                                device_id = %registered_device_id,
                                error = %err,
                                "Failed post-bind activation catch-up during RegisterDevice; closing connection (N20)"
                            );
                            return ControlFlow::Break(());
                        }
                    }

                    let mut catchup_cursor: Option<RevocationReplayCursor> = None;
                    let mut catchup_count = 0usize;
                    loop {
                        let (revoked_sessions, next_cursor) = match state
                            .db
                            .list_recently_revoked_hosted_assist_sessions_page_for_owner(
                                user_id,
                                &registered_device_id,
                                catchup_now,
                                lookback,
                                WS_RECONNECT_REVOCATION_PAGE_SIZE,
                                catchup_cursor.as_ref(),
                            ) {
                            Ok(page) => page,
                            Err(err) => {
                                tracing::warn!(
                                    %user_id,
                                    %conn_id,
                                    device_id = %registered_device_id,
                                    error = %err,
                                    "Failed post-bind revocation catch-up during RegisterDevice; closing connection"
                                );
                                return ControlFlow::Break(());
                            }
                        };
                        for revoked in revoked_sessions {
                            if !replayed_revoked.insert(revoked.session_id) {
                                continue;
                            }
                            if enqueue_signal_reliable(
                                tx,
                                Some(conn_id),
                                SignalingMessage::SessionGrantRevoked {
                                    session_id: revoked.session_id,
                                    target_device_id: revoked.target_device_id,
                                    assist_id: revoked.assist_id,
                                    reason: Some("协助授权在主机重连同步期间已被撤销".to_string()),
                                },
                                WS_RELIABLE_ENQUEUE_TIMEOUT,
                            )
                            .await
                            .is_err()
                            {
                                tracing::warn!(
                                    %user_id,
                                    %conn_id,
                                    device_id = %registered_device_id,
                                    "Aborting RegisterDevice: failed to reliably enqueue post-bind catch-up SessionGrantRevoked"
                                );
                                return ControlFlow::Break(());
                            }
                            catchup_count += 1;
                            revoked_replay_count += 1;
                        }
                        match next_cursor {
                            Some(next) => catchup_cursor = Some(next),
                            None => break,
                        }
                    }

                    if revoked_replay_count > 0 {
                        tracing::info!(
                            %user_id,
                            device_id = %registered_device_id,
                            revoked_replay_count,
                            revoked_pages,
                            catchup_count,
                            "Replayed recently revoked hosted SessionGrantRevoked sessions on RegisterDevice"
                        );
                    }
                }
                Err(err) => {
                    let _ = try_enqueue_signal(
                        tx,
                        Some(conn_id),
                        SignalingMessage::Error {
                            message: format!("设备注册失败: {err}"),
                        },
                    );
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
            // Security invariant: strictly verify `device_id` belongs to THIS WS connection.
            let bound_id = state.hub.bound_device_id(user_id, conn_id).await;
            if bound_id.as_deref() != Some(device_id.as_str()) {
                tracing::warn!(
                    %user_id,
                    %conn_id,
                    claimed_device_id = %device_id,
                    ?bound_id,
                    "Rejected UpdateHostState for unbound or mismatched device_id"
                );
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::Error {
                        message: "device_id 与当前信令连接未绑定或不匹配".to_string(),
                    },
                );
                return ControlFlow::Continue(());
            }

            sanitize_and_enrich_candidates(
                &mut candidates,
                peer_ip,
                behind_reverse_proxy,
                DEFAULT_LINKPULSE_HTTP_PORT,
            );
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
                    let _ = try_enqueue_signal(
                        tx,
                        Some(conn_id),
                        SignalingMessage::Error {
                            message: "设备尚未注册，无法更新主机状态".to_string(),
                        },
                    );
                }
                Err(err) => {
                    let _ = try_enqueue_signal(
                        tx,
                        Some(conn_id),
                        SignalingMessage::Error {
                            message: format!("更新主机状态失败: {err}"),
                        },
                    );
                }
            }
        }
        SignalingMessage::Heartbeat {
            device_id,
            timestamp,
        } => {
            // Security invariant: strictly verify `device_id` belongs to THIS WS connection.
            let bound_id = state.hub.bound_device_id(user_id, conn_id).await;
            if bound_id.as_deref() != Some(device_id.as_str()) {
                tracing::warn!(
                    %user_id,
                    %conn_id,
                    claimed_device_id = %device_id,
                    ?bound_id,
                    "Rejected Heartbeat for unbound or mismatched device_id"
                );
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::Error {
                        message: "心跳 device_id 与当前信令连接不匹配".to_string(),
                    },
                );
                return ControlFlow::Continue(());
            }

            state.hub.record_heartbeat(user_id, conn_id, timestamp).await;
            let _ = state
                .db
                .touch_device_last_seen(user_id, &device_id, Utc::now());
        }
        SignalingMessage::SilentPairCertificate { session_id, .. } => {
            tracing::warn!(
                %user_id,
                %conn_id,
                %session_id,
                "Rejected client-originated SilentPairCertificate over WebSocket"
            );
            let _ = try_enqueue_signal(
                tx,
                Some(conn_id),
                SignalingMessage::Error {
                    message: "禁止通过客户端信令直接发送 SilentPairCertificate，必须由服务端在有效会话授权后下发"
                        .to_string(),
                },
            );
        }
        SignalingMessage::SessionGrantRevoked { session_id, .. } => {
            tracing::warn!(
                %user_id,
                %conn_id,
                %session_id,
                "Rejected client-originated SessionGrantRevoked over WebSocket"
            );
            let _ = try_enqueue_signal(
                tx,
                Some(conn_id),
                SignalingMessage::Error {
                    message: "禁止通过客户端信令直接发送 SessionGrantRevoked，必须由服务端在撤权接口下发"
                        .to_string(),
                },
            );
        }
        SignalingMessage::RelayTunnelRequested { ticket } => {
            tracing::warn!(
                %user_id,
                %conn_id,
                ticket_id = %ticket.ticket_id,
                session_id = %ticket.session_id,
                target_device_id = %ticket.target_device_id,
                "Rejected client-originated RelayTunnelRequested over WebSocket"
            );
            let _ = try_enqueue_signal(
                tx,
                Some(conn_id),
                SignalingMessage::Error {
                    message: "禁止通过客户端信令直接发送 RelayTunnelRequested，必须由服务端在签发中转票据后下发"
                        .to_string(),
                },
            );
        }
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            ..
        } => {
            tracing::warn!(
                %user_id,
                %conn_id,
                %assist_id,
                %session_id,
                %target_device_id,
                "Rejected client-originated AssistSessionActivated over WebSocket"
            );
            let _ = try_enqueue_signal(
                tx,
                Some(conn_id),
                SignalingMessage::Error {
                    message: "禁止通过客户端信令直接发送 AssistSessionActivated，必须由服务端在远程协助兑换成功后下发"
                        .to_string(),
                },
            );
        }
        SignalingMessage::SilentPairPinRequested {
            session_id,
            target_device_id,
            pin,
            client_name,
            client_unique_id,
        } => {
            if let Err(reason) = authorize_silent_pair_pin(
                state,
                user_id,
                conn_id,
                session_id,
                &target_device_id,
                &pin,
                &client_name,
                &client_unique_id,
            )
            .await
            {
                tracing::warn!(
                    %user_id,
                    %conn_id,
                    %session_id,
                    %target_device_id,
                    %reason,
                    "Rejected unauthorized SilentPairPinRequested"
                );
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::SilentPairResult {
                        session_id,
                        target_device_id,
                        success: false,
                        method: "relay_pin".to_string(),
                        error: Some(reason),
                    },
                );
                return ControlFlow::Continue(());
            }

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
                "Routed authorized SilentPairPinRequested"
            );
            if delivered == 0 {
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::SilentPairResult {
                        session_id,
                        target_device_id,
                        success: false,
                        method: "relay_pin".to_string(),
                        error: Some("目标被控端未在线，无法自动完成静默配对".to_string()),
                    },
                );
            }
        }
        SignalingMessage::SilentPairResult {
            session_id,
            target_device_id,
            success,
            method,
            error,
        } => {
            let bound_id = state.hub.bound_device_id(user_id, conn_id).await;
            if bound_id.as_deref() != Some(target_device_id.as_str()) {
                tracing::warn!(
                    %user_id,
                    %conn_id,
                    %session_id,
                    claimed_target_device_id = %target_device_id,
                    ?bound_id,
                    "Rejected SilentPairResult from unbound or mismatched device"
                );
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::Error {
                        message: "SilentPairResult 发送方与目标设备不匹配".to_string(),
                    },
                );
                return ControlFlow::Continue(());
            }
            if let Err(reason) = verify_active_grant_for_target(
                state,
                user_id,
                session_id,
                &target_device_id,
                &method,
            ) {
                tracing::warn!(
                    %user_id,
                    %conn_id,
                    %session_id,
                    %target_device_id,
                    %reason,
                    "Rejected SilentPairResult for invalid or expired session grant"
                );
                let _ = try_enqueue_signal(
                    tx,
                    Some(conn_id),
                    SignalingMessage::Error { message: reason },
                );
                return ControlFlow::Continue(());
            }

            tracing::info!(
                %session_id,
                %target_device_id,
                success,
                %method,
                ?error,
                "Broadcasting verified SilentPairResult"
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
    ControlFlow::Continue(())
}

#[allow(clippy::too_many_arguments)]
async fn authorize_silent_pair_pin(
    state: &AppState,
    user_id: &str,
    conn_id: Uuid,
    session_id: Uuid,
    target_device_id: &str,
    pin: &str,
    client_name: &str,
    client_unique_id: &str,
) -> Result<(), String> {
    if target_device_id.trim().is_empty()
        || pin.trim().is_empty()
        || client_name.trim().is_empty()
        || client_unique_id.trim().is_empty()
    {
        return Err("静默配对请求缺少必要参数".to_string());
    }

    let sender_device_id = state
        .hub
        .bound_device_id(user_id, conn_id)
        .await
        .ok_or_else(|| "当前信令连接尚未绑定设备，拒绝静默配对请求".to_string())?;

    let sender_registered = state
        .db
        .get_device_for_user(user_id, &sender_device_id)
        .map_err(|err| format!("校验发送设备归属失败: {err}"))?;
    if sender_registered.is_none() {
        return Err("发送方设备不属于当前账号，拒绝静默配对请求".to_string());
    }

    if sender_device_id == target_device_id {
        return Err("不能向当前设备自身发起静默配对".to_string());
    }

    // N07 defense-in-depth: tool-only grants (`view == false`) never need Apollo/Sunshine media
    // pairing and must never claim a silent media pairing slot.
    if let Some(grant) = state
        .db
        .get_session_grant(session_id)
        .map_err(|err| format!("查询会话授权失败: {err}"))?
    {
        if grant.user_id == user_id && !grant.allowed_permissions.view {
            return Err("仅工具会话授权不包含画面查看权限，拒绝发起媒体静默配对".to_string());
        }
    }

    match state
        .db
        .claim_silent_pair_pin(session_id, user_id, target_device_id, client_unique_id, Utc::now())
        .map_err(|err| format!("原子核验并领取静默配对资格失败: {err}"))?
    {
        Ok(_) => Ok(()),
        Err(ClaimSilentPairPinError::NotFound) => {
            Err("缺少有效的会话授权，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::UserMismatch) => {
            Err("会话授权不属于当前账号，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::TargetMismatch) => {
            Err("目标设备与会话授权不匹配，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::Revoked) => {
            Err("会话授权已被撤销，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::Expired) => {
            Err("会话授权已过期，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::NotConsumed) => {
            Err("会话授权尚未完成消费核验，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::AlreadyClaimed) => {
            Err("该会话授权的静默配对资格已被使用，禁止重复配对".to_string())
        }
        Err(ClaimSilentPairPinError::SpkiUnbound) => {
            Err("会话授权未绑定主控端证书指纹，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::ClientUniqueIdMismatch) => {
            Err("主控端设备标识与会话授权不匹配，拒绝静默配对请求".to_string())
        }
        Err(ClaimSilentPairPinError::TargetRemoteDisabled) => {
            Err("目标设备不存在或已关闭「允许本机被远程」开关".to_string())
        }
    }
}

fn verify_active_grant_for_target(
    state: &AppState,
    user_id: &str,
    session_id: Uuid,
    target_device_id: &str,
    method: &str,
) -> Result<crate::db::SessionGrantRecord, String> {
    let grant = state
        .db
        .get_session_grant(session_id)
        .map_err(|err| format!("查询会话授权失败: {err}"))?
        .ok_or_else(|| "缺少有效的会话授权，拒绝静默配对请求".to_string())?;

    if grant.user_id != user_id {
        return Err("会话授权不属于当前账号，拒绝静默配对请求".to_string());
    }
    if grant.target_device_id != target_device_id {
        return Err("目标设备与会话授权不匹配，拒绝静默配对请求".to_string());
    }
    if grant.revoked {
        return Err("会话授权已被撤销，拒绝静默配对请求".to_string());
    }
    if grant.expires_at <= Utc::now() {
        return Err("会话授权已过期，拒绝静默配对请求".to_string());
    }
    if !grant.allowed_permissions.view {
        return Err("仅工具会话授权不包含画面查看权限，拒绝广播媒体配对结果".to_string());
    }
    if method == "apollo_state_json" {
        if grant.controller_spki_sha256.is_none() {
            return Err("会话授权未绑定客户端证书指纹，拒绝广播状态注入结果".to_string());
        }
    } else if !grant.consumed || !grant.pin_pair_claimed {
        return Err("会话授权尚未领取静默配对资格，拒绝广播配对结果".to_string());
    }
    Ok(grant)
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
    behind_reverse_proxy: bool,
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

    // Reverse-proxy safety: when reverse-proxy headers are present, `peer_ip` belongs to the
    // proxy/gateway (e.g. Docker 172.17.0.1 or Nginx 10.x) and must never be injected as a client
    // candidate. Even without proxy headers, never promote an arbitrary RFC1918 `peer_ip` above
    // client-reported LAN candidates (priority 100); only append it as a lower-priority fallback.
    if behind_reverse_proxy {
        return;
    }

    if let Some(IpAddr::V4(v4)) = peer_ip {
        if !v4.is_loopback() && is_rfc1918_ipv4(v4) && !is_proxy_tun_ipv4(v4) {
            let port = candidates
                .iter()
                .find_map(|c| c.addr.parse::<SocketAddr>().ok().map(|s| s.port()))
                .unwrap_or(default_port);
            let observed_addr = format!("{v4}:{port}");
            let already_has_ip = candidates.iter().any(|c| {
                c.addr
                    .parse::<SocketAddr>()
                    .ok()
                    .is_some_and(|s| s.ip() == IpAddr::V4(v4))
            });
            if !already_has_ip {
                candidates.push(ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: observed_addr,
                    priority: 50,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_ws_outbound_channel_drops_excess_messages_without_unbounded_growth() {
        let hub = SignalHub::default();
        let conn_id = Uuid::new_v4();
        let (tx, mut rx) = mpsc::channel::<SignalingMessage>(WS_OUTBOUND_CHANNEL_CAPACITY);
        hub.register_connection("user-1", conn_id, tx).await;
        hub.bind_device("user-1", conn_id, "dev-1".to_string())
            .await;

        let mut delivered = 0usize;
        for i in 0..(WS_OUTBOUND_CHANNEL_CAPACITY + 32) {
            delivered += hub
                .send_to_device(
                    "user-1",
                    "dev-1",
                    SignalingMessage::Error {
                        message: format!("msg-{i}"),
                    },
                )
                .await;
        }
        assert_eq!(
            delivered, WS_OUTBOUND_CHANNEL_CAPACITY,
            "bounded WS outbound channel must cap queued messages at WS_OUTBOUND_CHANNEL_CAPACITY"
        );

        let mut drained = 0usize;
        while rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, WS_OUTBOUND_CHANNEL_CAPACITY);
    }

    #[tokio::test]
    async fn notify_session_grant_revoked_targets_only_bound_host_device() {
        let hub = SignalHub::default();
        let host_conn = Uuid::new_v4();
        let other_conn = Uuid::new_v4();
        let (host_tx, mut host_rx) = mpsc::channel::<SignalingMessage>(16);
        let (other_tx, mut other_rx) = mpsc::channel::<SignalingMessage>(16);

        hub.register_connection("user-1", host_conn, host_tx).await;
        hub.bind_device("user-1", host_conn, "host-a".to_string())
            .await;
        hub.register_connection("user-1", other_conn, other_tx)
            .await;
        hub.bind_device("user-1", other_conn, "host-b".to_string())
            .await;

        let session_id = Uuid::new_v4();
        let assist_id = Uuid::new_v4();
        let delivered = hub
            .notify_session_grant_revoked(
                "user-1",
                "host-a",
                session_id,
                Some(assist_id),
                Some("owner revoked".to_string()),
            )
            .await;
        assert_eq!(delivered, 1);

        match host_rx.try_recv().expect("host-a receives revocation") {
            SignalingMessage::SessionGrantRevoked {
                session_id: got_sid,
                target_device_id,
                assist_id: got_aid,
                reason,
            } => {
                assert_eq!(got_sid, session_id);
                assert_eq!(target_device_id, "host-a");
                assert_eq!(got_aid, Some(assist_id));
                assert_eq!(reason.as_deref(), Some("owner revoked"));
            }
            other => panic!("expected SessionGrantRevoked, got {other:?}"),
        }
        assert!(
            other_rx.try_recv().is_err(),
            "unrelated device host-b must not receive host-a revocation"
        );
    }

    #[tokio::test]
    async fn notify_relay_tunnel_requested_targets_only_bound_host_device() {
        let hub = SignalHub::default();
        let host_conn = Uuid::new_v4();
        let other_conn = Uuid::new_v4();
        let (host_tx, mut host_rx) = mpsc::channel::<SignalingMessage>(16);
        let (other_tx, mut other_rx) = mpsc::channel::<SignalingMessage>(16);

        hub.register_connection("owner-a", host_conn, host_tx).await;
        hub.bind_device("owner-a", host_conn, "host-a".to_string())
            .await;
        hub.register_connection("owner-a", other_conn, other_tx)
            .await;
        hub.bind_device("owner-a", other_conn, "host-b".to_string())
            .await;

        let ticket = RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: "ws://127.0.0.1:8080/api/v1/relay/tunnel".to_string(),
            session_id: Uuid::new_v4(),
            target_device_id: "host-a".to_string(),
            controller_spki_sha256: "spki-14141414141414141414141414141414".to_string(),
            token: "lpr1.deadbeef".to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(120),
            supports_business_bus: true,
            supports_media_direct: false,
        };
        let delivered = hub
            .notify_relay_tunnel_requested("owner-a", ticket.clone())
            .await;
        assert_eq!(delivered, 1);

        match host_rx.try_recv().expect("host-a receives RelayTunnelRequested") {
            SignalingMessage::RelayTunnelRequested { ticket: got } => {
                assert_eq!(got, ticket);
            }
            other => panic!("expected RelayTunnelRequested, got {other:?}"),
        }
        assert!(
            other_rx.try_recv().is_err(),
            "unrelated device host-b must not receive host-a RelayTunnelRequested"
        );
    }

    #[tokio::test]
    async fn notify_assist_session_activated_targets_only_bound_host_device() {
        let hub = SignalHub::default();
        let host_conn = Uuid::new_v4();
        let other_conn = Uuid::new_v4();
        let (host_tx, mut host_rx) = mpsc::channel::<SignalingMessage>(16);
        let (other_tx, mut other_rx) = mpsc::channel::<SignalingMessage>(16);

        hub.register_connection("owner-a", host_conn, host_tx).await;
        hub.bind_device("owner-a", host_conn, "host-a".to_string())
            .await;
        hub.register_connection("owner-a", other_conn, other_tx)
            .await;
        hub.bind_device("owner-a", other_conn, "host-b".to_string())
            .await;

        let assist_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let perms = SessionPermission::view_only();
        let expires_at = Utc::now() + chrono::Duration::seconds(300);
        let delivered = hub
            .notify_assist_session_activated(
                "owner-a",
                assist_id,
                session_id,
                "host-a",
                "ctrl-b",
                "spki-18181818181818181818181818181818",
                perms,
                expires_at,
            )
            .await;
        assert_eq!(delivered, 1);

        match host_rx.try_recv().expect("host-a receives AssistSessionActivated") {
            SignalingMessage::AssistSessionActivated {
                assist_id: got_aid,
                session_id: got_sid,
                target_device_id,
                controller_device_id,
                controller_spki_sha256,
                allowed_permissions,
                expires_at: got_exp,
            } => {
                assert_eq!(got_aid, assist_id);
                assert_eq!(got_sid, session_id);
                assert_eq!(target_device_id, "host-a");
                assert_eq!(controller_device_id, "ctrl-b");
                assert_eq!(
                    controller_spki_sha256,
                    "spki-18181818181818181818181818181818"
                );
                assert_eq!(allowed_permissions, perms);
                assert_eq!(got_exp, expires_at);
            }
            other => panic!("expected AssistSessionActivated, got {other:?}"),
        }
        assert!(
            other_rx.try_recv().is_err(),
            "unrelated device host-b must not receive host-a AssistSessionActivated"
        );
    }

    #[test]
    fn reverse_proxy_rfc1918_peer_ip_is_not_promoted_to_highest_priority() {
        // 1. Behind reverse proxy: RFC1918 peer_ip (e.g. Docker bridge 172.17.0.1) is NOT injected.
        let mut cands = vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "192.168.1.50:48189".to_string(),
            priority: 100,
        }];
        sanitize_and_enrich_candidates(
            &mut cands,
            Some(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))),
            true,
            DEFAULT_LINKPULSE_HTTP_PORT,
        );
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].addr, "192.168.1.50:48189");

        // 2. Without proxy headers: arbitrary RFC1918 peer_ip must NOT outrank client LAN candidate.
        let mut cands2 = vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "192.168.1.50:48189".to_string(),
            priority: 100,
        }];
        sanitize_and_enrich_candidates(
            &mut cands2,
            Some(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))),
            false,
            DEFAULT_LINKPULSE_HTTP_PORT,
        );
        assert_eq!(cands2[0].addr, "192.168.1.50:48189");
        assert_eq!(cands2[0].priority, 100);
        let fallback = cands2
            .iter()
            .find(|c| c.addr.starts_with("172.17.0.1:"))
            .expect("fallback candidate appended");
        assert!(fallback.priority < 100);

        // 3. Proxy TUN fake-IP stripped; empty candidate fallback uses default port 48189.
        let mut cands3 = vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 100,
        }];
        sanitize_and_enrich_candidates(
            &mut cands3,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 8))),
            false,
            DEFAULT_LINKPULSE_HTTP_PORT,
        );
        assert_eq!(cands3.len(), 1);
        assert_eq!(cands3[0].addr, format!("192.168.5.8:{DEFAULT_LINKPULSE_HTTP_PORT}"));
    }

    #[tokio::test]
    async fn enqueue_signal_reliable_waits_for_backpressure_and_delivers_all_messages() {
        let (tx, mut rx) = mpsc::channel::<SignalingMessage>(4);
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            while let Some(msg) = rx.recv().await {
                if let SignalingMessage::Error { message } = msg {
                    received.push(message);
                }
                if received.len() % 4 == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            received
        });

        for i in 0..32 {
            enqueue_signal_reliable(
                &tx,
                None,
                SignalingMessage::Error {
                    message: format!("reliable-{i}"),
                },
                Duration::from_secs(2),
            )
            .await
            .expect("reliable enqueue must await capacity instead of dropping");
        }
        drop(tx);

        let received = reader.await.expect("reader task finishes");
        assert_eq!(received.len(), 32);
        for (i, msg) in received.iter().enumerate() {
            assert_eq!(msg, &format!("reliable-{i}"));
        }
    }

    #[tokio::test]
    async fn enqueue_signal_reliable_returns_err_on_timeout_and_closed_channel() {
        let (tx, rx) = mpsc::channel::<SignalingMessage>(1);
        enqueue_signal_reliable(
            &tx,
            None,
            SignalingMessage::Error {
                message: "fill-slot".to_string(),
            },
            Duration::from_millis(100),
        )
        .await
        .expect("first slot fits");

        // Channel full with stalled reader -> MUST time out and return Err(()).
        let stalled = enqueue_signal_reliable(
            &tx,
            None,
            SignalingMessage::Error {
                message: "overflow".to_string(),
            },
            Duration::from_millis(40),
        )
        .await;
        assert!(
            stalled.is_err(),
            "stalled outbound channel must return Err(()) after timeout"
        );

        // Closed receiver -> MUST fail immediately with Err(()).
        drop(rx);
        let closed = enqueue_signal_reliable(
            &tx,
            None,
            SignalingMessage::Error {
                message: "after-close".to_string(),
            },
            Duration::from_secs(1),
        )
        .await;
        assert!(
            closed.is_err(),
            "closed outbound channel must return Err(())"
        );
    }

    #[tokio::test]
    async fn register_device_returns_break_when_reliable_reconciliation_enqueue_fails() {
        use linkpulse_proto::{DeviceCapabilities, DeviceOs, DeviceRegisterPayload, VideoCodec};

        let db = crate::db::Database::open_in_memory().expect("in-memory sqlite");
        let alice = db
            .create_user("ws-abort-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let now = Utc::now();
        let revoked_sid = Uuid::new_v4();
        db.insert_session_grant(
            revoked_sid,
            &alice.user_id,
            "dev-ws-abort",
            "tok-abort",
            Some("spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            &SessionPermission::view_only(),
            None,
            now - chrono::Duration::minutes(1),
            now + chrono::Duration::minutes(10),
        )
        .expect("insert grant");
        db.revoke_session_grant(revoked_sid, &alice.user_id)
            .expect("revoke grant");

        let state = AppState::new(db, "test-secret".to_string());
        let conn_id = Uuid::new_v4();
        let (tx, rx) = mpsc::channel::<SignalingMessage>(1);
        state
            .hub
            .register_connection(&alice.user_id, conn_id, tx.clone())
            .await;
        // Close receiver immediately to simulate dropped peer socket during RegisterDevice replay.
        drop(rx);

        let flow = handle_client_message(
            &state,
            &alice.user_id,
            conn_id,
            None,
            false,
            &tx,
            SignalingMessage::RegisterDevice {
                device: DeviceRegisterPayload {
                    device_id: "dev-ws-abort".to_string(),
                    name: "Abort Host".to_string(),
                    os: DeviceOs::Windows,
                    os_version: "Windows 11".to_string(),
                    display_label: "1080p".to_string(),
                    codec_label: "H264".to_string(),
                    capabilities: DeviceCapabilities {
                        os: DeviceOs::Windows,
                        max_resolution: "1920x1080".to_string(),
                        max_fps: 60,
                        codecs: vec![VideoCodec::H264],
                        chroma_444: false,
                        virtual_display: false,
                    },
                    candidates: vec![],
                    mac_address: None,
                    allow_remote: true,
                    probe_port: None,
                    apollo_http_port: None,
                    apollo_https_port: None,
                },
            },
        )
        .await;
        assert!(
            flow.is_break(),
            "N18: RegisterDevice MUST return ControlFlow::Break(()) when reliable enqueue fails"
        );
    }
}
